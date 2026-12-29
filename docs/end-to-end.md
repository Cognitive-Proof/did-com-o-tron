# Signing CAWG assertions from a phone wallet: end to end

## Purpose of this document

This document describes a working, end-to-end implementation in which a person uses a **CAWG certificate held in
the wallet on their smartphone** to sign the **CAWG identity assertion** (and, where asked, a consent assertion) in a
**C2PA manifest**. It covers every step: getting the certificate, being asked to sign, delegating to someone else or
to a product, and how a verifier checks the result.

Each workflow below lists what the person sees, what happens on the wire, and what each side checks. The steps link
to screenshots of the real exchange. The phone screens are in [wallet-screens](wallet-screens/README.md) (IDs **A**,
**E**, **D**, **C**, **G**, **R**, **S**) and the web screens are in [web-screens](web-screens/README.md) (IDs **W**,
**X**).

The implementation has three parts:

| Part | Role | Here |
|---|---|---|
| **did-com-o-tron** | The C2PA conforming product: it builds and signs the manifest, and asks the wallet to sign the identity assertion | This repository, `127.0.0.1:8080` in the screenshots |
| **Bifold wallet** (Android, Credo 0.8) | The person's wallet: holds the key and certificate, shows each request, and signs | `../bifold-wallet`, branch `feat/cawg-signoff` |
| **ca-example-cawg** | An example certificate authority that issues CAWG certificates to wallets | [Cognitive-Proof/ca-example-cawg](https://github.com/Cognitive-Proof/ca-example-cawg), `localhost:4011` |

Two protocols are defined for this. Both are drafts and run over DIDComm v2:

- [CAWG Certificate Enrollment 1.0](protocols/cawg-cert-enroll-1.0.md): how a wallet gets its certificate from a CA.
- [CAWG Sign-off 1.0](protocols/cawg-signoff-1.0.md): how a product asks a wallet to sign, consent or delegate.

[CAWG Identity Assertion Profile 1.0](protocols/cawg-identity-assertion-1.0.md) says how a sign-off becomes the
`cawg.identity` assertion in the manifest.

## Terms

**C2PA (Coalition for Content Provenance and Authenticity).** A standard for attaching signed provenance
information ("Content Credentials") to media. The information is a **manifest**, made of **assertions** (statements
about the asset) and a **claim** that the product signs with its own certificate.

**C2PA conforming product.** Software that creates or edits assets and writes C2PA manifests, such as a camera app,
an editing tool or a publishing system. Here, did-com-o-tron.

**CAWG (Creator Assertions Working Group).** Defines assertions that let a *person or organisation* (not only the
product) put their name to an asset. Now part of the Decentralized Identity Foundation.

**CAWG identity assertion (`cawg.identity`).** An assertion in the manifest, signed by the person's own key, that
names them and lists which other assertions (including the hard binding to the asset's bytes) they vouch for. Here it
is always the X.509 form, `cawg.x509.cose`: a COSE signature with the person's certificate chain.

**CAWG certificate.** An X.509 certificate for the wallet's key, issued by a CA whose root C2PA validators trust for
CAWG identity. It names the person by their email address. The key stays in the wallet.

**Consent assertion (`cawg.consent`).** A verifiable credential, in consent-a-tron's model, that records the person's
consent to particular uses of the asset (for example editorial and archival, with no AI training). Public terms are
readable in the manifest; private terms (such as a fee) appear only as a salted digest that can later be checked
against the revealed agreement.

**Delegation (`cawg.delegation`).** A verifiable credential in which a person (the **principal**) lets an **agent**
sign for them, limited to one production, a set of uses and a period of at most 31 days, and revocable through a
status list. It is did-com-o-tron's proposed assertion, defined in
[schemas/cawg-delegation-assertion.schema.json](../schemas/cawg-delegation-assertion.schema.json).

**DIDComm v2.** An open, transport-agnostic messaging protocol, incubated by the Decentralized Identity Foundation
(DIF), that gives secure, private, end-to-end encrypted communication between parties identified by Decentralized
Identifiers (DIDs). It is a messaging layer for wallets, credential exchange and decentralised apps that doesn't
depend on a central messaging platform. New protocols, like the two above, are defined as sets of message types on
top of it.

**DID (Decentralized Identifier).** An identifier that resolves to a document holding keys and service endpoints.
Three methods are used here:

- `did:peer`: a new pairwise DID for each connection, so two connections can't be linked to each other.
- `did:key`: the DID form of the wallet's signing key. It is the same key that the CAWG certificate certifies.
- `did:web`: the long-lived identity of a service, resolved from its website (`/.well-known/did.json`).

**Out-of-band (OOB) invitation.** A link or QR code that starts a DIDComm connection. The person scans it with
their wallet.

## Why DIDComm v2

The wallet has to do more than present a credential:

- It has to show exactly what is being signed: the thumbnail, the asset hash, the assertions covered and any terms.
- It has to sign bytes that the C2PA library produces in the middle of signing.
- It has to cosign a consent credential.
- It has to grant and revoke scoped delegations, and receive notices later about what was signed under them.

DIDComm v2 lets us define these as a protocol over one encrypted, mutually authenticated connection. The connection
can be kept open (WebSocket) while the product signs, and reopened later for notices. Credo and Bifold already
implement DIDComm v2, so adding the two protocols was a module, not a new stack.

### Alternatives dismissed

**OpenID for Verifiable Credentials (OID4VC).** A family of specifications from the
[OpenID Foundation](https://openid.net/sg/openid4vc/) that extends OAuth 2.0 and OpenID Connect to issue and present
verifiable credentials. OpenID4VCI issues credentials and OpenID4VP presents them, so a person can keep tamper-evident
attributes in a wallet and share only what is needed with a verifier. It is built for *presenting* credentials to a
verifier. It has no standard way for a wallet to *sign* an assertion on request, and no messages for C2PA or CAWG:
showing the asset, signing the COSE structure mid-build, cosigning consent, or delegating and revoking.

**CHAPI (Credential Handler API) and WACI (Wallet and Credential Interactions).** Both are still drafts, and both
are about moving credentials between a website and a wallet, not about signing.

**DIDComm's own Present Proof 3.0 and Issue Credential 3.0.** They present and issue verifiable credentials. Neither
signs an arbitrary payload, and Issue Credential doesn't issue X.509 certificates from a CSR. That is why the two
dedicated protocols exist.

## Workflows

1. [Receiving a CAWG certificate from a certificate authority](#1-receiving-a-cawg-certificate-from-a-certificate-authority)
2. [A C2PA conforming product requests a CAWG identity assertion](#2-a-c2pa-conforming-product-requests-a-cawg-identity-assertion)
3. [Creating a consent assertion for a C2PA conforming product](#3-creating-a-consent-assertion-for-a-c2pa-conforming-product)
4. [Delegating authority to a C2PA conforming product](#4-delegating-authority-to-a-c2pa-conforming-product)
5. [Delegating authority to another individual](#5-delegating-authority-to-another-individual)
6. [Verifying the result](#6-verifying-the-result)

Every workflow starts the same way: the product or CA shows an **invitation** (QR code or link), the person scans it
with their wallet (wallet **A2**; pasting a link, **A3**, was used on the emulator), and the wallet opens a DIDComm
connection with a fresh `did:peer`. In the Sign-off workflows, the wallet keeps the connection open on a WebSocket
until the exchange ends.

---

## 1. Receiving a CAWG certificate from a certificate authority

**Goal:** the wallet ends up with an X.509 certificate for its own key, issued under a root that C2PA validators
trust for CAWG, naming the person's verified email address. The key never leaves the phone.

Protocol: [CAWG Certificate Enrollment 1.0](protocols/cawg-cert-enroll-1.0.md), profile `participant`.

### What the person does

In production, the person signs in to the CA's certificate registry and buys the certificate. That is the
CA's identity proofing: the CA confirms the mailbox, takes payment with an address check, and may check ID. At the
end, the registry shows an invitation that is tied to that enrollment, and the person scans it with their wallet.
This is the `enrollment` proofing method.

The example CA stands in for the purchase with an emailed code. It shows both ways in:

**a. Starting on the CA's website** (the `enrollment` route):

| Step | Web | Phone |
|---|---|---|
| Enter the email | [X10](web-screens/X10-ca-enroll-1.png) | |
| Enter the code from the email | [X11](web-screens/X11-ca-enroll-2-code.png) | |
| The site shows an invitation; the person scans it | [X12](web-screens/X12-ca-enroll-3-connect-wallet.png) | [E6](wallet-screens/15-enroll-web-email.png) |
| Both screens show the key's fingerprint; the person confirms on the website that they match | [X13](web-screens/X13-ca-enroll-4-confirm-key.png) | [E7](wallet-screens/16-enroll-web-fingerprint.png) |
| Certificate issued | [X14](web-screens/X14-ca-enroll-5-certificate.png) | [E5](wallet-screens/14-enroll-issued.png) |

**b. Starting in the wallet** (`email-code`, lower assurance): the person scans the CA's "Enroll from your wallet"
invitation ([X2](web-screens/X02-ca-wallet.png)), and the wallet asks for the email
([E1](wallet-screens/10-enroll-email.png), [E2](wallet-screens/11-enroll-email-filled.png)). The CA emails a
six-digit code ([X4](web-screens/X04-ca-outbox.png) is the example CA's outbox). The person types it into the wallet
([E3](wallet-screens/12-enroll-code.png); a wrong code: [E4](wallet-screens/13-enroll-wrong-code.png)) and the
certificate is issued ([E5](wallet-screens/14-enroll-issued.png)). Mailbox control alone is weaker proofing, so a CA
that offers this issues those certificates under a different policy OID. Products that need more assurance can
refuse them.

### On the wire

```
wallet (applicant)                         CA
 │── request ──────────────────────────────▶│ CSR, profile, email, did:key
 │◀──────────────────────────── challenge ──│ nonce, proofing method
 │   (email-code: the code arrives by email)
 │── response (signed) ────────────────────▶│ proof of possession over the nonce (+ code)
 │   (enrollment: the person confirms the fingerprint on the website)
 │◀──────────────────────────────── issue ──│ certificate chain
 │── ack ──────────────────────────────────▶│
```

- The wallet makes a new Ed25519 key and sends a PKCS#10 CSR for it. The CA decides the certificate's contents
  (CN and SAN = the verified email, `emailProtection` and `documentSigning`, up to 365 days) and ignores everything
  else in the CSR.
- The `response` carries a detached JWS by the key as a `did:key`. It covers the CA's nonce, the thread and the
  connection DIDs, so it can't be replayed on another connection.
- **The wallet checks** the issued chain against the CAWG roots it already trusts, not against what the CA says.
  It also checks that the leaf certifies its own key. Only then does it store the certificate.

The CA's `did:web` document can list the roots it issues under, so a wallet can check the CA before connecting.

---

## 2. A C2PA conforming product requests a CAWG identity assertion

**Goal:** the person puts their name to one asset. The product signs the manifest with its own certificate, and
the person's wallet signs the `cawg.identity` assertion inside it.

Protocol: [CAWG Sign-off 1.0](protocols/cawg-signoff-1.0.md), mode `direct` (flow 1).

### What the person does

1. In the product, an asset is uploaded ([W1](web-screens/W01-sign-empty.png),
   [W2](web-screens/W02-sign-uploaded.png), [W3](web-screens/W03-uploaded-asset.png)) and someone chooses **Request
   sign-off** ([W4](web-screens/W04-request-signoff.png)). The product shows an invitation
   ([W6](web-screens/W06-waiting.png)).
2. The person scans it. The wallet shows the request: purpose, who is asking, the thumbnail, the asset's SHA-256,
   what the signature covers, the role, and which certificate they sign as
   ([D1](wallet-screens/20-direct-request-1.png), [D2](wallet-screens/20-direct-request-2.png)). The product's page
   shows that the person is looking at it ([W7](web-screens/W07-person-approving.png)).
3. The person taps **Approve and sign** ([D3](wallet-screens/22-direct-signed.png)), or **Decline**
   ([D4](wallet-screens/33-declined.png), [W11](web-screens/W11-declined.png)).
4. The product finishes the manifest and shows the result ([W8](web-screens/W08-signed.png),
   [W9](web-screens/W09-signed-result.png)).

### On the wire

```
product (requester)                        wallet (principal)
 │── request ─────────────────────────────▶│ purpose, asset hash, thumbnail, assertions,
 │                                         │ roles, accepted CAWG roots, challenge
 │◀──────────────────────── consent ───────│ signed; certificate chain (x5c)
 │   product checks the chain, starts building the manifest
 │── sign-request ────────────────────────▶│ the COSE Sig_structure to sign
 │◀────────────────────── signature ───────│
 │   product verifies, writes the manifest, reads it back
 │── ack ─────────────────────────────────▶│ the finished cawg.identity assertion
```

**The product checks:**

- the challenge;
- that the wallet's `did:key` is the certificate's key;
- that the chain leads to a CAWG root it accepts and is in date.

**The wallet checks** that the `sign-request` covers exactly the assertions it announced, plus the hard binding, and
nothing else. Then it signs.

**The product checks** the signature against the certificate before C2PA ever uses it. It writes the manifest, and
validates the result as Trusted.

**In the `ack`,** the product sends back the identity assertion it actually wrote. The wallet confirms that the
assertion carries its own signature over what it approved, and nothing else, and keeps a record of the sign-off.

The wallet never sees the whole manifest. It signs the CAWG `Sig_structure`, which commits to the hashes of the
referenced assertions. How that becomes `cawg.identity` is in the
[identity assertion profile](protocols/cawg-identity-assertion-1.0.md).

---

## 3. Creating a consent assertion for a C2PA conforming product

**Goal:** the same as workflow 2, but the person also gives consent to particular uses of the asset, recorded as a
`cawg.consent` assertion. The person's identity assertion covers it.

Protocol: Sign-off `direct` with a consent credential in the `request`. (Consent can also be given by an agent under
a delegation: see workflows 4 and 5.)

### What the person does

1. In the product, **Request sign-off** with **Also ask for their consent**. Choose a template (here
   `editorial-release`), the person's email, public terms (territory GB, uses editorial and archival) and private
   terms (fee, engagement) ([W5](web-screens/W05-request-signoff-consent.png)).
2. The wallet's request now lists the consent ([C1](wallet-screens/30-consent-request-1.png)), the public terms and
   the private agreement ([C2](wallet-screens/30-consent-request-2.png)), and the full release text
   ([C3](wallet-screens/30-consent-request-3.png)).
3. The person approves ([C4](wallet-screens/31-consent-signed.png)). The result in the product shows the consent
   ([W10](web-screens/W10-signed-consent-result.png)).

### On the wire and checks

- The product issues the consent credential and signs it with its own proof. The credential is bound to the hash
  that the signed asset's C2PA hard binding will have. The private terms appear only as a salted digest. The full
  agreement goes to the wallet in the `request`.
- **The wallet checks:**
  - the product's proof;
  - that the credential's subject is the email in the wallet's certificate. A consent for someone else is refused
    before the person sees it ([C5](wallet-screens/32-consent-email-mismatch.png)).
  - that the digest matches the agreement it was sent.

  It then cosigns the credential in its `consent` message.
- **The product checks** that only the participant's proof was added, by the certificate's key. It writes the
  credential byte for byte as `cawg.consent`, makes the identity assertion reference it, and runs consent-a-tron's
  `verify_asset` on the result before accepting it.

Later, anyone given the private agreement can check it against the manifest's digest
([W24](web-screens/W24-verify-agreement-box.png)).

---

## 4. Delegating authority to a C2PA conforming product

**Goal:** the person lets the product sign many assets for them, for a limited time and scope, without being asked
each time. Each asset is still signed with a CAWG identity assertion, now by the product's **agent certificate**,
and carries the delegation as proof of authority.

Protocol: Sign-off `delegate` (to grant), then flow 2 (per asset: no exchange, only a `notice`).

### What the person does

1. In the product, under **Delegations**, someone chooses a production (a URI), the allowed uses and up to 31 days,
   and creates an invitation ([W15](web-screens/W15-delegations.png),
   [W16](web-screens/W16-delegation-invitation.png)).
2. The wallet shows **Let an agent sign for you**, with the scope, the period and the agent
   ([G1](wallet-screens/40-grant-request.png)). The person approves ([G2](wallet-screens/41-granted.png),
   [W17](web-screens/W17-delegation-granted.png)).
3. From then on, the product signs uploads under the grant with no one in the loop
   ([W14](web-screens/W14-sign-under-delegation.png), [W18](web-screens/W18-sign-under-delegation-filled.png),
   [W19](web-screens/W19-signed-under-delegation-result.png)). Consent can be given on the person's behalf
   at the same time, within the grant's uses.
4. The wallet gets a `notice` for each asset. The notices are listed under Settings → Signing delegations
   ([G3](wallet-screens/42-home-after-notices.png), [G4](wallet-screens/43-delegations-list.png)). The product logs
   them too ([W20](web-screens/W20-held-grant-expanded.png)).
5. Either side can revoke: the person from the wallet ([G5](wallet-screens/44-revoked-by-wallet.png)), or the
   product ([G6](wallet-screens/45-revoked-by-requester.png), [W21](web-screens/W21-held-grant-revoked.png)).

### On the wire and checks

```
product (requester, agent)                 wallet (principal)
 │── request (delegate) ──────────────────▶│ production, uses, window, agent key, status entry
 │◀──────────────────────────── grant ─────│ signed: CawgDelegationCredential + x5c
 │── ack ─────────────────────────────────▶│ countersigned credential
 │   … for each asset …
 │── notice ──────────────────────────────▶│ (when connected, or on next connection)
 │◀──────────────────────────── revoke ────│ (or ──▶)
```

- The wallet issues the delegation credential from its `did:key` to the product's agent key. The credential has a
  revocation entry on the product's status list (`/status/delegations-1`), which names the DID that signs that list
  (`did:web:<host>:status`), and no onward delegation.
- **The product checks** the grant:
  - the credential is exactly what it asked for;
  - the key belongs to the person's certificate;
  - the certificate's email.

  Then it adds the agent's proof.
- **Before signing each asset**, the product checks the grant's window, its status bit, and that the production and
  uses are in scope. It signs the identity assertion with its agent certificate, covering a `cawg.delegation`
  assertion. That assertion holds the credential, the person's certificate, the status check and the use.
- With consent, the product issues the consent credential with the delegation as its `evidence`, and its agent
  cosigns it. Uses outside the grant, AI training, or consent for someone else are refused before signing.

---

## 5. Delegating authority to another individual

**Goal:** the person (the principal) lets another person sign for them, for example a producer on a shoot. The
other person (the agent) uses their own wallet and their own CAWG certificate. Each asset carries the agent's
identity assertion and the delegation that authorises it.

Protocol: Sign-off `delegate` (principal grants to the agent's `did:key`), `accept` (the agent countersigns), then `delegated` (flow 3, per asset, with
the agent's wallet).

### What happens

1. In the product, under **Delegations**, someone chooses **a remote agent wallet** and gives the agent's `did:key`
   (the key in the agent's CAWG certificate). The principal grants it from their wallet, as in workflow 4.
2. The product then shows an invitation for the agent, whose wallet shows who the delegation is from, for what and
   until when. When the agent accepts, the grant is active. Until then it can't be used.
3. To sign an asset, **Request sign-off** with **A remote agent signs for them**, choosing the delegation and the
   uses, and optionally adding consent ([W13](web-screens/W13-request-signoff-remote-agent.png)). The invitation goes to
   the agent.
4. The agent's wallet shows **Sign for** the principal, under the delegation, and which certificate they sign as
   ([R1](wallet-screens/50-delegated-request-1.png), [R2](wallet-screens/50-delegated-request-2.png)). They approve
   ([R3](wallet-screens/51-delegated-signed.png)). With consent: [R4](wallet-screens/52-delegated-consent-1.png)–
   [R6](wallet-screens/52-delegated-consent-3.png).
5. The principal's wallet gets a `notice` for each asset.

In the screenshots, the phone is the agent (photographer@example.com). A test wallet is the principal
(participant@example.com).

### On the wire and checks

- In an `accept` request the product sends the agent the principal's delegation and certificate. **The agent's wallet
  checks** that both belong together, that the delegation is to its own key and is what the request says, and returns
  it with its proof added. The product checks that nothing else changed, and sends both wallets the countersigned
  credential.
- The product relays the delegation to the agent in a `delegated` request. **The agent's wallet checks:**
  - the delegation names it;
  - it comes from the principal;
  - it carries both proofs, is in date and covers the use.

  A delegation to someone else is refused ([R7](wallet-screens/53-delegated-not-this-agent.png)). The agent
  cosigns any consent for the principal within the delegation, and
  signs the identity assertion with its own certificate. The rest of the exchange is as in workflow 2.
- **The product checks:**
  - the agent is the delegation's subject;
  - the delegation came back unchanged;
  - the grant's window, status and scope, again, right before signing.

  It then verifies the whole chain in the result and sends the principal a `notice`.
- A grant to a remote agent can't be used by the product's own agent, and a grant to the product can't be used by a
  remote agent.

---

## 6. Verifying the result

Any C2PA validator that trusts the CAWG root can check the identity assertion. did-com-o-tron's **Verify** page
([W22](web-screens/W22-verify-empty.png)) also checks the consent and delegation chain, one check per line
([W23](web-screens/W23-verify-delegated-consent.png)). The same report is available as `POST /api/verify` and the
`verify` command.

1. **C2PA:** the claim signature, the hard binding to the asset's bytes, and trust in the product's certificate.
2. **Identity:** each `cawg.identity` is a `cawg.x509.cose` signature that verifies under the certificate's key. Its
   referenced assertions match, one of them is the hard binding, and the chain leads to a trusted CAWG root.
3. **Consent:** only read if the identity assertion references it. consent-a-tron's checks cover the schema, both
   proofs, the binding to the asset, and that the participant is the identity signer.
4. **Delegation:** human → agent → consent, checked in order:
   - the principal's certificate holds the key that issued the delegation;
   - both delegation proofs verify;
   - the identity is signed by the delegated agent;
   - the use is in scope;
   - the grant is not revoked (its status is checked live when the list is the product's own);
   - any consent carries the delegation as evidence, is cosigned by the agent, and is within scope.

An asset without Content Credentials is reported as such ([W25](web-screens/W25-verify-no-credentials.png)). A
changed byte fails the C2PA check ([W26](web-screens/W26-verify-tampered.png)).

## Trust and security notes

- **One key, one identity.** The certificate binds the wallet's `did:key` to a verified email. Every signed message
  is checked against that key, and the CA refuses to certify a key it has already certified for someone else.
- **The wallet decides what it trusts.** It checks certificates against CAWG roots it already holds, refuses
  requests that cover more than they announced, and refuses consent or delegations that aren't for it.
- **Nothing is signed blind.** The person sees the thumbnail, the hash, the assertions, the terms and the scope
  before approving. After signing, the wallet confirms that what was written is what it signed.
- **Delegations are narrow.** Each one is for one production, a set of uses, at most 31 days and no onward
  delegation. It can be revoked by either side, the status is checked before every signature, and the principal
  is told about every use.
- **Privacy.** Connections use pairwise `did:peer` DIDs. Private consent terms are only a salted digest in the
  manifest. The certificate does reveal the person's email and key, and is public once used in a manifest.

## Status

All five workflows run end to end between the Bifold wallet on Android, did-com-o-tron and ca-example-cawg. They
are also tested against a Credo-ts wallet (`interop/credo`) and by did-com-o-tron's own test suite. Everything uses
test PKI. The protocols are drafts with provisional `cawg.io` PIURIs, and `cawg.delegation` is a proposed
assertion. Open UI points found while capturing the screenshots are noted under each screen in
[wallet-screens](wallet-screens/README.md) and [web-screens](web-screens/README.md).
