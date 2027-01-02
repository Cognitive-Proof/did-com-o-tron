# CAWG ZCAP Delegation Profile 1.0

**Draft revision 3.** See [common conventions and migration](cawg-didcomm-common-1.0.md). Examples omit some required envelope fields and proofs.

This proposed profile uses [Sign-off](cawg-signoff-1.0.md) threading, messages, errors and
PIURI. The delegation service is the requester. The X.509 agent acceptance exchange does
not apply. DIDComm support in the service is pending.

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

The person's approval is the signed `body.publish_card: true`. It is separate from `attribution`, so that a wallet
that only asked about the name can't be taken to have agreed to more.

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
2. makes the ZCAP. The request determines all of it but `id`, the principal key and `created`:

   | ZCAP | Value |
   |---|---|
   | `@context` | exactly the [array below](#capability-context) |
   | `id` | a fresh `urn:uuid` |
   | `invocationTarget` | the principal key's `did:key` |
   | `parentCapability` | `urn:zcap:root:` and the percent-encoded `invocationTarget` |
   | `controller` | `agent` |
   | `allowedAction` | `allowed_action` |
   | `expires` | `valid_until` |
   | `caveat` | a `CawgDelegatePolicy` with `delegateType` and `delegateName`, then a `CawgDelegationStatus` with `statusPurpose: "revocation"` and the `status` entry |
   | `proof` | `eddsa-jcs-2022` by the principal key, `proofPurpose: "capabilityDelegation"`, `capabilityChain` with only `parentCapability`, `created` now |

3. sends the `grant`. This example shows a pseudonymous card grant.

#### Capability context

The ZCAP, and its proof's own `@context`, MUST have exactly these four entries in this order: the three of the
profile's example, then the revision 3 status extension.

```json
[
  "https://w3id.org/zcap/v1",
  "https://w3id.org/security/data-integrity/v2",
  "https://cawg.io/identity/1.5/delegation/context/",
  "https://cawg.io/delegation/status/v3"
]
```

The service refuses any other array with `…delegation-invalid`.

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
in both fields, attach `card` instead of `x5c`, and add `"publish_card": true`. No other grant has `publish_card`.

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
   the checks under [`consent`](cawg-signoff-1.0.md#consent-signed-direct-delegated). For a public card grant,
   `publish_card` is `true` and the card can be used as [card evidence](#card-evidence). Any other grant has no `publish_card`;
4. `principal_key` equals the ZCAP invocationTarget and verifies the ZCAP proof.
   Require a known attribution value. For public require key equality and forbid
   `principal-proof`. For pseudonymous require a fresh key distinct from signer and agent and verify
   `principal-proof` with the fresh key. Enforce any requested `signer_key`;
5. the ZCAP follows the profile, says exactly what the request asked for, and was `created` between the
   `request` and now, with 60 seconds allowed on each side for clock differences;
6. the ZCAP ID is fresh. For a pseudonymous grant reject any principal key
   previously seen by the service as an identity, agent or principal key. Never
   accept a prior pseudonymous key as a later identity, principal or agent key.
   Public identity keys may recur in public grants. Apply these checks after
   exact retry lookup and atomically with registration.

It refuses with `…expired` or `…invalid-challenge` (1), `…key-binding` (2 and 4), `…untrusted-cert` (3) or
`…delegation-invalid` (5 and 6, and a missing or unexpected `publish_card`). When the status of the card, a certificate or the grant is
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

A card discloses the verified name to the service in either mode, and two people can have the same one. The service SHOULD therefore link each
`signer_key` once to an account that stays the same whatever wallet the person uses, so that they can see and revoke all
their grants in one place. In Utopia, that account is the pairwise `sub` that Utopia ID gives the service.

1. If a card answered and `signer_key` has no link, the `ack` of the `grant` has a `link_url`: an `https` page on the host of the service's
   `did:web`. The ZCAP is stored, but the service issues nothing for it yet.
2. The wallet MUST refuse a `link_url` on another host. It tells the person that the permission doesn't work until they
   finish, and opens the page in the browser.
3. The person signs in at the login provider with the **same card**. The provider gives the service the person's account
   identifier, and the `did:key` that presented the card (its **holder key**).
4. The service links that holder key to that account. Every grant by that key, waiting or later, now belongs to the
   account, subject to the activation checks below.

Linking changes ownership only. Before activating each waiting grant and before
each invocation, verify the stored grant, ZCAP signature and mode-specific proofs, holder/account match
(for cards), agent, scope, validity window, credential or certificate chain and
[active status](cawg-didcomm-common-1.0.md#status-decisions) of the grant and
identity evidence. Serialize activation and issuance with revocation. Recheck at
commit. Expired and revoked grants are terminal even after a later login. Unknown
status blocks activation and use until fresh checks pass. Apply the same checks
immediately for already linked holders and certificate grants.

The service MUST link only the holder key that the login provider reports. It MUST NOT take a key from the URL, the page or
the browser's session. Then one key has signed both the `grant` and the sign-in, and a `link_url` sent to somebody
else is harmless: it links their key to their own account. The service MUST NOT move a linked key to another account.

Any sign-in with a card makes the link, so a person who used the service's web page with this card needs no `link_url`. After
that, the login provider isn't needed for a `grant` or a `revoke`. A new wallet, or a card with a new key, is linked once in
the same way, and the grants of both are listed together.

This is for cards. With a certificate no link is needed: its verified email address, or without one its key, already identifies the person.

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

- **Public certificate** — include the approved `x5c` chain. Verify the chain
  and match its leaf key to the ZCAP invocationTarget before reporting the
  certified identity.
- **Public card** — include the exact approved name from the verified card and holder DID matching
  invocationTarget as claims attested by the ICA service, and the card as [card evidence](#card-evidence).
  The card proves whose key it is, and the ZCAP proves that the key authorized this agent, so the
  verifier doesn't rely on the service for either.
- **Pseudonymous** — identify the principal only by invocationTarget. Omit the
  principal’s name, email, certificate, card, holder DID, account identifiers and any link
  to the underlying identity from all public outputs, including URLs and status
  metadata. Use opaque grant and status identifiers.

Keep the DIDComm plaintext, proof attachments and account linkage private in
both modes. Serve only the signed capability at `delegation_url`. Reject missing
or inconsistent attribution evidence. If the ICA format mandates a real name,
pseudonymous issuance is unavailable. Never fill it with the private identity.

### Card evidence

Without the card, only the service says that the principal key is this person's. A service that is dishonest or
compromised could make a key, sign a ZCAP with it and attest any name. With the card, a verifier can check each step:

| Statement | Signed by |
|---|---|
| This key belongs to this person | the card's issuer, in the card |
| This agent may sign in this role until this date | that key, in the ZCAP |
| The agent uses that permission for this file | the agent, in the invocation |

For every file signed under a public card grant, the service MUST add the `card` attachment of the accepted grant to the
ICA credential's `evidence`, beside the delegation evidence:

```jsonc
"evidence": [
  { "type": ["CawgDelegationEvidence"], "invocation": { /* with the ZCAP */ } },
  { "type": ["CawgPrincipalCardEvidence"], "card": { /* the card, exactly as the wallet sent it */ } }
]
```

The card MUST:

- have a proof with selective disclosure, such as a derived `ecdsa-sd-2023` proof, unless it has no claims but the name.
  Never embed a base proof: whoever has it can disclose the other claims;
- disclose only the name, the holder key as `credentialSubject.id`, and what its issuer makes mandatory. For a Citizen
  Card those are `issuer`, `validFrom`, `validUntil` and `credentialStatus`. The wallet MUST NOT send more, and the service
  MUST refuse more with `…untrusted-cert`;
- be at most 8 KiB as JCS, so that the agent can reserve space for the signature.

The `name` in `verifiedIdentities` is made from the card by a rule fixed for its type. For a Citizen Card it is
`given_name`, a space and `family_name`, with no other change.

The service MUST NOT add card evidence to any other credential. For a pseudonymous grant that would reveal the person,
and the card's holder key wouldn't match the ZCAP. If it has no usable card for a public card grant, it issues nothing.

Anyone can copy a card out of a file, so a card alone MUST NOT be taken as proof that its holder is present. Require a
fresh proof by the holder key as well.

#### Checking card evidence

The verifier first checks the ICA credential, ZCAP, invocation and time stamp as above. Then, with its own code or a
verifier it trusts other than the ICA issuer, it checks that:

1. there is one `CawgPrincipalCardEvidence`, and the card keeps to the rules above;
2. the card's `issuer` and type are ones the verifier itself trusts to identify people. The ICA credential, the grant
   and the card can't establish that;
3. the card's proof verifies with a key its issuer authorizes for assertions;
4. `credentialSubject.id` is the ZCAP's `invocationTarget` and the ICA credential's subject;
5. the name made from the card is exactly the `name` in `verifiedIdentities`;
6. the trusted time of signing is not before the card's `validFrom`, and is before its `validUntil`.

| Result | When | What to show |
|---|---|---|
| **Confirmed** | every check passes | the name, as confirmed by the card's issuer |
| **Asserted** | a name, but no card or certificate evidence | the name, as stated by the delegation service only |
| **Undetermined** | the issuer isn't trusted, its DID document or the card's contexts can't be obtained, or the document doesn't have the key that the proof names | as Asserted, with the reason |
| **Invalid** | there is card evidence and another check fails | the delegation doesn't hold |

The verifier MUST show the difference between Confirmed and Asserted where it shows the name, not only in details. A
compromised service can always leave the card out, so this label is what makes the evidence worth having. A verifier's
policy MAY refuse Asserted names.

A status list gives the card's status now, not when the file was signed. Show a card that is revoked now
[separately](cawg-didcomm-common-1.0.md#status-decisions), with the time of signing. It doesn't make the file invalid, but the service's
word is then the only evidence that the card was good at the time.

A permission given on a service's web page with a key made for it has no card evidence, because no card
names that key. Its names are Asserted. Supporting it would need a proof by the card's holder key over the ZCAP's digest,
which this revision doesn't define.

#### Grants made before this change

A grant without `publish_card` carries no approval to publish the card. The service MUST NOT embed a card for it, and MUST
stop issuing public card credentials under it. The person gives a new permission. Files signed
earlier keep their proofs, and their names are Asserted.

### After the `grant`

- **Signing.** For each file the agent sends the service an invocation of the ZCAP over HTTPS, and gets the `signature` of a
  `cawg.identity` assertion with `sig_type` `cawg.identity_claims_aggregation`. The profile and Route A define this, not
  Sign-off: there is no `delegated` request, and no `cawg.delegation` assertion.
- **`notice`.** The service never sees the asset, so the body is `{ "grant_id", "invocation_id", "hard_binding", "role",
  "signed_at", "agent" }`. `hard_binding` is the `c2pa.hash.*` entry (`url`, `hash`) of the invocation. It says that a
  credential was issued, not that the file was finished.
- **`revoke`.** For requester notifications use the stored requester DID rule. For principal requests follow [Sign-off](cawg-signoff-1.0.md#revoke-signed-either-party), with a `proof` by the `signer_key` of the `grant` in either mode. The service sets the status bit before it sends `ack`, and issues nothing for that ZCAP afterwards.
- **Lost wallet.** The service MUST offer another way to revoke that identifies the same person. With a
  [link](#linking-the-wallet), that is its web page: the person signs in with their card in any wallet, and sees and revokes
  all their grants.
- **Renewal.** A new `request` with the same terms and a later `valid_until`. Repeat attribution selection and approval, issue a fresh ZCAP and generate a new key only for pseudonymous grants. The old grant keeps its original attribution and remains subject to expiry, revocation and status checks.

### Needed in Utopia first

- **Utopia ID** has to report the holder key to the Delegation Service at sign-in. It knows the key already, but its ID
  tokens don't say it. Only this client should get it: the key is the same everywhere, so it would let other services track
  a person.
- **The Delegation Service** has to speak DIDComm, call the Utopia Verifier, and keep the links. It sees the card, with only
  the name shown. Today it doesn't see the card at all.
- **For card evidence:** the wallet has to ask for and sign `publish_card`. The Delegation Service has to require it, refuse
  a card that discloses more than the name, and embed the card. The Utopia Verifier has to check the card against its own trusted issuers
  and label names that are only Asserted.

### Open questions on card evidence

- `CawgPrincipalCardEvidence` and `card` are names of this proposal. CAWG's delegation context has to define them.
- The 8 KiB limit has to be tried with real cards, along with the space that agents reserve.
- The card's issuer has to keep its old public keys available. Otherwise files change from Confirmed to Undetermined
  when it changes its key.


## Trust and privacy

- **Linking someone else's wallet:** the login provider reports which key presented the card, so a link can't be made for
  a key the person doesn't hold.
- **Copied grants.** Require the identity signature and mode-specific possession
  checks for each fresh challenge.
- **Service trust.** The service sees both identities and could disclose their
  relationship. Pseudonymity limits public disclosure and does not protect
  against a dishonest service or identifying information elsewhere in the asset.
- **What card evidence protects against.** A dishonest or compromised service, or login provider, can't produce a Confirmed
  name for a permission the person didn't sign. It still can produce an Asserted one, ignore a revocation, or refuse to
  issue. Whoever holds the card issuer's key or the person's holder key can still produce a Confirmed name.
- **What card evidence discloses.** It is lasting, transferable proof by the issuer of the person's name. The holder key,
  status entry and proof are the same or comparable wherever the card was shown, so files can be linked to those
  uses. The status entry also lets anyone follow whether the card is revoked. Someone who doesn't want this chooses `pseudonymous`.
