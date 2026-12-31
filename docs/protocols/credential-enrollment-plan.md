# Credential-based CAWG certificate enrollment

Discussion draft · Proposed work across did-com-o-tron, ca-example-cawg and participating wallets

## Goal

Let a CA offer certificates for verified identity, affiliation and qualifications. The CA specifies which evidence qualifies and which verified values appear in the certificate. The wallet chooses an offer locally, obtains informed consent and verifies the result. A relying party can interpret the certificate without receiving the underlying credentials.

The first demonstration should answer one question. Can a member of AUTRA, a performers' union, prove who they are and that the union authorizes their certificate, and then sign an asset whose public identity shows only their professional name and the union?

## Design boundaries

- Use the [CAWG Certificate Policy](https://github.com/decentralized-identity/cawg-certificate-policy) as the baseline, pinned as described in [policy baseline](#policy-baseline). Record unresolved editorial issues before claiming compatibility. A CA documents its evidence checks in its certification practice statement (CPS). The proposed enrollment manifest describes the part a wallet needs.
- Keep participant and agent signing roles separate from individual, sponsor and organization validation. A verified job title does not confer authority to act for an employer. Require the existing grant or other applicable authorization separately.
- A valid credential proves what its issuer asserted. Document why that issuer, evidence source and verification procedure qualify for each attribute. Identify any independent checks the CA still performs.
- Keep current enrollment methods and existing certificates working. Negotiate new capabilities explicitly. Never silently substitute mailbox verification for unmet identity requirements.
- A credential that shows only employment, membership or a qualification does not prove who someone is. Pair it with accepted identity evidence.
- Use test roots, synthetic people and test policy identifiers until the profile and operational controls have been reviewed.

## Policy baseline

Pin the policy at commit [`0cedf05`](https://github.com/decentralized-identity/cawg-certificate-policy/tree/0cedf05). At that commit a verifiable credential is not accepted as identity evidence, so a certificate issued on one is not compliant. This plan assumes the pull requests below. All are open and none is adopted. A mobile driver's licence is the exception: the pinned text already accepts one as identity evidence, without a presence check. Track each as an expected change, separate from the pinned text, and label the pilot non-compliant until the ones it relies on merge.

| Pull request | What this plan takes from it | Needed for |
|---|---|---|
| [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16) Credentials as identity evidence | Accepted issuers, required checks including the person's presence, and the limits on employment and qualification credentials | Individual and sponsor cases |
| [#17](https://github.com/decentralized-identity/cawg-certificate-policy/pull/17) Evidence describes one person | Methods for tying several items of evidence to one applicant, including a mobile driver's licence by name and birth date | Sponsor case |
| [#18](https://github.com/decentralized-identity/cawg-certificate-policy/pull/18) Signed enterprise RA authorization | A newsroom can authorize a certificate with a credential its journalist holds | Sponsor case |
| [#19](https://github.com/decentralized-identity/cawg-certificate-policy/pull/19) Ongoing affiliation | Sponsor validation lasts only while the affiliation does. Revocation when it ends | Sponsor lifecycle |
| [#11](https://github.com/decentralized-identity/cawg-certificate-policy/pull/11) People and organizations only | No certificates for software or services | `agent` profile |
| [#12](https://github.com/decentralized-identity/cawg-certificate-policy/pull/12) Lifecycle numbers | 366-day certificates, evidence reuse of 366 days for individuals and 825 for organizations, longer retention | Renewal and retention |
| [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13) Levels of assurance | LOA1 for one mailbox or one DID, LOA2 for verified identity, email optional at LOA2 | Profiles, SAN and Sign-off |
| [#20](https://github.com/decentralized-identity/cawg-certificate-policy/pull/20) DID in the certificate | A certificate with a verified identity (LOA2) can also name the subscriber's DID, at their request | Sign-off without an email |
| [#21](https://github.com/decentralized-identity/cawg-certificate-policy/pull/21) Presence check for an mDL | The person is compared with the licence's portrait, live | Any case with a mobile driver's licence |
| [#22](https://github.com/decentralized-identity/cawg-certificate-policy/pull/22) Professional names | A certificate can show a stage name or pen name that the CA has verified, in `pseudonym`, while it keeps the legal name private | Creators known by another name |

If a pull request changes or is rejected, revisit every row and section that cites it.

## 1. Reconcile the policy and the existing protocols

Produce a requirements matrix with one row per field or verification rule. Record the upstream section and revision, whether the rule is pinned or expected, mandatory or prohibited use, accepted evidence, CA checks, wallet checks and a corresponding test.

| Validation profile | Proposed example | Constraints to exercise |
|---|---|---|
| Individual | Independent creator | Exclude organization fields. Test personal name and pseudonym separately: they are [separate offers](cawg-cert-enrollment-manifest-1.0.md#professional-names). |
| Sponsor | AUTRA member, later a newsroom journalist | Verify organization name and identifier, applicant authority, individual identity and an ongoing affiliation. Verify any organizational title separately. |
| Organization | Publisher | Verify legal entity and applicant authority. Exclude personal names and title. Domain control alone is insufficient. |

Compare [initial validation](https://github.com/decentralized-identity/cawg-certificate-policy/blob/main/docs/modules/ROOT/partials/policy/identification-and-authentication/initial-identity-validation.adoc) and [certificate fields](https://github.com/decentralized-identity/cawg-certificate-policy/blob/main/docs/modules/ROOT/partials/policy/certificate-crl-and-ocsp-profiles/certificate-profile-2.adoc) with the current [enrollment profiles](cawg-cert-enroll-1.0.md#profiles). Resolve required SAN types, email assumptions, EKUs, certificate policy OIDs, key algorithms and lifetime separately. Check whether a public SAN or persistent key defeats a proposed pseudonym.

These differences are already known. The [enrollment](cawg-cert-enroll-1.0.md) and [Sign-off](cawg-signoff-1.0.md) specs now carry these resolutions. The example CA, did-com-o-tron and the exchange vectors don't yet.

| Topic | Enrollment protocol before the update | Policy | Resolution |
|---|---|---|---|
| Renewal key | A new key is a SHOULD | A key is never certified twice | Make a new key a MUST and refuse any key the CA has certified before |
| Renewal proofing | The CA may skip it. The example CA allows two years from the last proofing | Evidence can be reused for 825 days. [#12](https://github.com/decentralized-identity/cawg-certificate-policy/pull/12) cuts this to 366 for individuals | Treat renewal as a new application that may reuse evidence still within its age limit |
| Subscriber agreement | Not mentioned | Executed before issuance | Include the agreement and its digest in the signed approval in section 3 |
| `agent` profile | Service name proofed by `did:web` | No matching certificate type | Keep it outside the policy, under its own policy OID, and never present it as policy-compliant |
| Assurance labels | The test CA's web enrollment is called LOA2 | [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13) defines LOA2 as full identity validation | Rename the protocol's levels, or show that web enrollment meets LOA2 |
| Email | Required as `identifier`, CN and SAN for participants | [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13) makes it optional at LOA2 and bars it from CN | Add a non-email request identifier and change Sign-off (section 3) |
| End of affiliation | No deadline | Revoke within 5 days of learning of it | Add the trigger and deadline (section 5) |

**Exit condition** — Identify a testable subset and label every deviation from the pinned draft. Give every known difference above an owner and a decision. Send unresolved interpretation questions to the upstream review backlog.

## 2. Specify a transport-independent enrollment manifest

The [manifest spec](cawg-cert-enrollment-manifest-1.0.md) is a first draft, with a [JSON Schema](../../schemas/cawg-cert-enrollment-manifest.schema.json), valid and invalid [examples](manifest-examples/) and `scripts/check_manifest.py`. It uses DCQL for the evidence, so no new query syntax was needed. The points below are what it has to cover.

- Identify the CA, offer, immutable version, validity window, CPS, validation profile, allowed signing roles, policy identifiers and certificate lifetime. Specify canonical bytes, digest calculation and how the CA authenticates the offer.
- Express required evidence, alternatives, minimum counts and distinct issuers where independence matters. Bind allowed issuers to specific credential types, formats, claim paths and purposes. Define when one credential may satisfy multiple requirements.
- Mark each requirement as identity evidence, supplementary evidence or enterprise RA authorization, following [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16) and [#18](https://github.com/decentralized-identity/cawg-certificate-policy/pull/18). Reject an offer that accepts supplementary evidence alone as proof of identity.
- For identity evidence, state the basis for accepting the issuer and the maximum age of its check. Measure age from when the issuer verified the person, not from when it issued the credential. Refuse a credential whose issuer relied only on another credential.
- State which [#17](https://github.com/decentralized-identity/cawg-certificate-policy/pull/17) method the CA uses to establish that all evidence describes one person.
- Define three uses of evidence. Private checks decide eligibility. Direct mappings populate permitted certificate fields. Derived statements require a documented rule, meaning and encoding. Defer arbitrary extensions and executable templates.
- Specify value types, normalization, length limits, missing values, conflicts and duplicate destinations. Reject prohibited outputs even when the CA configuration asks for them.
- Publish offer references in the CA service description. Let wallets match locally without sending a credential inventory. Treat discovery as a hint and verify the CA independently.

**Exit condition** — A CA and wallet independently evaluate the same fixtures and agree on evidence requirements, permitted disclosures and expected certificate fields. So far one program checks the fixtures. This needs two independent implementations.

## 3. Extend DIDComm enrollment and consent

Update [enrollment](cawg-cert-enroll-1.0.md), [Sign-off](cawg-signoff-1.0.md), common conventions and [recovery vectors](revision-3.md). The [common conventions](cawg-didcomm-common-1.0.md#migration) already set the version rule. Until a 1.0 wallet or service is released to others, change revision 3 in place and move all implementations together. After that, use a new major version and PIURI. No 1.0 wallet has been created yet, so the changes in this plan go into revision 3 in place. Synchronize the example CA's copy and wallet integration guide.

1. The wallet selects an offer and sends its version and digest with the CSR. Define a request identifier for offers without email.
2. The CA authenticates the selected offer in the signed challenge. Bind the offer, exact proof request, nonce, CA audience, peers, parent and nested threads, CSR digest, role and expiry to the pending transaction.
3. Before presentation, show what the CA receives, what it retains and what becomes public. Include the retention period the policy requires. Request only the attributes needed. Disclose whole-credential exposure when selective disclosure is unavailable. Allow cancellation before sending evidence.
4. Use the existing nested Present Proof exchange for one or more credentials. Verify each issuer, evidence type, holder binding, validity and status. Establish that all evidence describes one person using a [#17](https://github.com/decentralized-identity/cawg-certificate-policy/pull/17) method. Start with issuer-authenticated binding to the same holder key. A matching name, or presenting everything in one session, is not enough. Reject bearer credentials, unknown status and contradictory identities. Keep the separate CSR key proof.
5. Define a CA-authenticated preview of the exact public identity fields, policy identifiers and validity bounds before issuance. Bind the wallet's CSR-signed approval to that preview, the verified presentation and the digest of the subscriber agreement. The approval also states that the information is correct. If a value changes, require fresh approval. Explain that cancellation here cannot undo evidence already shared.
6. Consume evidence atomically with issuance. Preserve exact retry behavior. Check the returned leaf, chain, key, extensions, policy and approved values before acknowledgment. Refuse use and define remediation for a mismatched leaf.

The preview and approval add steps between `response` and `issue`. Their messages, deadlines, problem codes and [transitions](revision-3.md#transitions) are now specified, as is [when evidence is consumed](cawg-cert-enroll-1.0.md#when-evidence-is-consumed). They apply only to requests that name an offer, so enrollment without one keeps its messages. Still to do are exchange vectors for these steps.

### Certificates without an email

[Sign-off](cawg-signoff-1.0.md) matches the consent subject and the delegation principal to the certificate's email. A verified journalist whose certificate has no email could enroll and then fail to sign. Sign-off now uses a DID as the [principal identifier](cawg-signoff-1.0.md#principal-identifier) instead, in the `direct`, `delegated` and grant checks. Keep the email check for certificates that carry one. The delegation credential is public, so do not put a private email in its principal instead.

- Accept any DID method that the parties support. Require the certificate's key to be listed under `assertionMethod` in the DID document. For `did:key`, the DID must be the one for the certificate's key.
- For a DID whose document can change, such as `did:web`, check the binding when the consent or grant is signed and before each use of a grant. A later verifier relies on the certificate naming the DID. Otherwise it resolves the DID itself, and reports it as unverified if that fails.
- Let the certificate name the DID in a URI SAN when the applicant asks for it, so a verifier can check the binding without resolving the DID. The CA resolves the DID and confirms the key before issuance. The policy does not allow this entry yet. [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13) proposes it at LOA1 and [#20](https://github.com/decentralized-identity/cawg-certificate-policy/pull/20) at LOA2. Until they merge, treat a DID in the SAN as a labelled deviation.
- Add the requested DID to the enrollment request and the preview in step 5. Show that it becomes public. The wallet checks that the issued leaf contains exactly the approved DID.
- Never use the connection's pairwise `did:peer`, which must stay private.
- A DID does not hide links between assets. The certificate and its key already connect everything they sign, and a `did:web` also reveals its domain. Use a separate certificate, key and DID for each pseudonym.

**Exit condition** — Publish complete signed transcripts for success, cancellation, changed offer, failed verification and retry. Complete enrollment and Sign-off with a certificate that has no email. Older peers reject unsupported requests safely.

## 4. Build the reference implementation

The example CA supports `enrollment`, `email-code`, `did-web` and renewal. It has no presentation support, so complete this groundwork first:

- Add Present Proof, credential verification, holder binding and status checks to the CA and CLI wallet.
- Add a web page for the [presence check](cawg-cert-enroll-1.0.md#presence-check), which every offer with identity evidence starts from.
- For a [government photo ID](cawg-cert-enrollment-manifest-1.0.md#government-photo-id), add a camera capture on that page and an agent's decision, with specimen documents only. The real examination needs a provider.
- For the [mobile driver's licence](cawg-cert-enrollment-manifest-1.0.md#mobile-drivers-licence), add a web page that requests one by an ISO/IEC 18013-7 method, a list of accepted issuing authorities, and a test authority with synthetic licences. Simulate the [presence check](cawg-cert-enroll-1.0.md#presence-check) and mark it as a test. Don't process real faces before legal advice and a choice of provider.
- Stop putting the CA's own name in the subject. Every leaf now has `O=NotSSL Example`, which individual certificates must not contain and which would name the wrong employer in a sponsor certificate.
- Issue from a subordinate CA with `pathLenConstraint=0`. The root now signs leaves directly.
- Keep the evidence date used for the renewal limit, and apply the limits from section 1.

Then build the individual case with one synthetic identity credential that contains a photo, followed by the sponsor case. The synthetic issuer does not meet the [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16) issuer rules, so mark its certificates with a test policy OID. Reuse synthetic fixtures based on the [issuer](../credential-issuer-service.md) and [status service](../status-list-service.md) designs. Verify format support before depending on either service. The issuer makes status optional, but [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16) requires it, so issue every identity credential with a revocation entry. It signs credentials as `vc+jwt`, which DCQL can't request. Add one of the manifest's [formats](cawg-cert-enrollment-manifest-1.0.md#query-and-evidence), or use another issuer for the pilot.

In the sponsor case the organization acts as enterprise RA. The CA validates it and its representative's authority, and confirms its signing key through a reliable method of communication. The organization then issues each of its people a credential that expressly authorizes the certificate. An ordinary employment or membership credential does not. The first sponsor is [AUTRA](#autra-as-the-first-sponsor). The table shows the journalist case, which can follow.

| Evidence for the newsroom example | Private verification | Proposed public result |
|---|---|---|
| Identity | Accepted identity credential or document and a presence check, or attributes validated by the newsroom as enterprise RA. Holder match | Approved personal name |
| Newsroom authorization and CA organization checks | Express authorization that is current and not withdrawn, employer identity, applicant authority, verified role | Organization name, organization identifier and verified job title |
| Press accreditation | Supplementary evidence only. Active, applicable and shown to describe the same person | No membership number or raw credential |

An accreditation check used only for eligibility does not communicate accreditation to a verifier. If a verifier must recognize that qualification, define a documented issuer-specific policy OID and explicit relying-party rules. Check whether the OID itself reveals sensitive information. Never infer accreditation from a job title.

### AUTRA as the first sponsor

**Partly done** (30 December 2026) — AUTRA and the CA do their parts, tested locally with a card from AUTRA and the CA's test wallet. Nothing is deployed, and Open Wallet's part is still to do.

Give members of [AUTRA](https://autra.utopia-world.dev), the made-up performers' union of Utopia World, a certificate that shows their professional name and AUTRA. AUTRA takes the place of a newsroom in the first sponsor case. This is a demonstration, so it pretends where the policy asks for more.

| Step | What happens in the demonstration | What the policy would need |
|---|---|---|
| 1. Join | The member signs up and enters their names, as today. A short "AUTRA is reviewing your application" wait stands in for staff, like the wait for a result at the hospital | Somebody at AUTRA checks the names against its records |
| 2. Get the card | AUTRA sends the membership card it issues today to the wallet. No second credential | An authorization of the certificate, bound to the member's key ([#18](https://github.com/decentralized-identity/cawg-certificate-policy/pull/18)) |
| 3. Show it to the CA | On the CA's page the member presents the card from their wallet. The CA checks AUTRA's signature, the card's dates and that the member is in good standing, and **pretends that membership is the authorization** | Membership alone doesn't count |
| 4. ID and presence | Simulated, as for the CA's other names. The legal name has to match the card | A real check of a photo ID and the person ([#17](https://github.com/decentralized-identity/cawg-certificate-policy/pull/17)) |
| 5. Certificate | The professional name from the card, marked as a pseudonym, and AUTRA as the organization, for example "Jane Sterling, AUTRA". Never the legal name | Also independent evidence that the name is in public use ([#22](https://github.com/decentralized-identity/cawg-certificate-policy/pull/22)) |

The certificates carry a test policy OID of their own, and the CA's page and practice statement say what was pretended. Nothing may suggest that AUTRA employs the member. Withdrawal by AUTRA isn't part of the demonstration. The member can still revoke the certificate.

The card is a W3C 1.1 credential with an `Ed25519Signature2018` proof and no holder key, which an offer's `query` can't ask for. So the CA asks for it on its page, outside the enrollment protocol, and the offer has the method [`ca-check`](cawg-cert-enrollment-manifest-1.0.md), like the CA's simulated names today. The specifications don't change.

- **AUTRA** — Built: only the wait, with a setting for its length.
- **CA** — Built: the page step that requests and checks the card, and a `sponsor` offer for a professional name with an organization.
- **Open Wallet** — [Offers](cawg-cert-enroll-1.0.md#offers), previews and approvals. It can present the card, but can't receive it yet: it doesn't look up the `did:web` of a JSON-LD card's issuer. A trial copy with that added received the card and showed it to the CA.

**Exit condition** — A new member goes from joining AUTRA to a certificate with their professional name and AUTRA, using Open Wallet, and signs a file with it. Without a valid card there is no certificate. The legal name isn't in it.

After the demonstration, a real authorization credential, withdrawal, and a newsroom that authorizes its journalists can follow. The [journalist example](manifest-examples/journalist.json) stays as the specification's example of a sponsor.

Implement wallet discovery, consent, certificate inspection and rejection in the CLI first, then the graphical wallet.

[Open Wallet](https://github.com/Cognitive-Proof/didcomm-tauri-wallet) already does revision 3 for a certificate that names an email: enrollment, renewal, revocation and Sign-off passed against the example CA on 30 December 2026. It has no DID certificates, offers, previews or approvals yet, so it can't get a verified person's or professional name certificate.

**To do** — Create the 1.0 wallet. It does not exist yet. Settle the revision 3 changes in this plan before releasing it to others, because the release freezes the 1.0 message formats.

Exercise [Sign-off](cawg-signoff-1.0.md) and [identity assertion verification](cawg-identity-assertion-1.0.md) on a signed asset. Inspect the embedded chain and metadata for unintended disclosures.

**Exit condition** — Demonstrate single-credential enrollment, multi-credential enrollment, a rejected mixed-person presentation and a rejected employment credential that carries no authorization. Verify the signed asset independently and confirm no raw evidence was embedded.

## 5. Define lifecycle and failure behavior before deployment

- Classify each claim as verified at issuance or dependent on continuing status. Define maximum age and recheck frequency. For the pilot, cap validity at the earliest required evidence expiry, the CA limit or 366 days, and require fresh proof for renewal of dependent claims.
- Distinguish expired, suspended, revoked and unavailable evidence. Block issuance and renewal on unknown required status. Define monitoring, outage handling and revocation triggers before promising ongoing validity.
- Treat the end of an affiliation as a revocation trigger. The pinned draft already requires the CA to revoke within 5 days of learning of a material change. [#19](https://github.com/decentralized-identity/cawg-certificate-policy/pull/19) names the end of an affiliation explicitly and gives the enterprise RA 5 days to request revocation. Decide how the CA learns, for example from the newsroom revoking its authorization credential. Use an individual certificate for work limited to one project or session.
- Specify the smallest audit record that satisfies the policy, plus retention and deletion. The pinned draft requires at least two years after the certificate expires. [#12](https://github.com/decentralized-identity/cawg-certificate-policy/pull/12) raises this to the life of the issuing CA plus seven years. Record verified attributes, issuer, credential type, validity, the issuer's verification date and the result of each check. Avoid logging raw presentations. Document correlation and third-party status lookup risks.
- Change renewal only as section 1 requires, and say which existing certificates are affected. Test old certificates, active grants, trusted timestamps and historical verification after revocation. Renewal alone does not revoke the previous certificate.

**Exit condition** — Simulate departure from an employer, accreditation expiry, status outage and key rotation. Document the resulting behavior for new signing, existing grants and earlier assets.

## 6. Interoperability and upstream review

Add positive and negative fixtures to CI for issuer and type mismatches, duplicate evidence, wrong audience, replay, changed CSR, policy downgrade, missing organization identifier, forbidden fields, conflicting names, unsupported selective disclosure, expired evidence, evidence past its age limit, unknown status, supplementary evidence offered as identity, matching names with different people, authorization that has expired or been withdrawn, reused keys, a DID that does not list the certified key and unexpected certificate values. Run existing enrollment and all three sign-off flows as regression tests.

Credential evidence, one-person binding, enterprise RA authorization, ongoing affiliation and DIDs in certificates are now proposed in [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16), [#17](https://github.com/decentralized-identity/cawg-certificate-policy/pull/17), [#18](https://github.com/decentralized-identity/cawg-certificate-policy/pull/18), [#19](https://github.com/decentralized-identity/cawg-certificate-policy/pull/19) and [#20](https://github.com/decentralized-identity/cawg-certificate-policy/pull/20). Follow their review and bring back implementation findings. Prepare separate proposals, one issue each, for attribute mapping and privacy and for a CAWG extended key usage. Share a minimal manifest and test vectors for feedback after internal review. Move the pin forward as pull requests merge, and rerun the matrix each time before enabling production profiles.

## Decisions for the first design review

| Question | Proposed starting point |
|---|---|
| Which case should drive the design? | Sponsor-validated, first with an [AUTRA member](#autra-as-the-first-sponsor) and later a journalist. Build the individual case first as the simplest implementation test |
| How much flexibility should CAs have? | Declarative rules bounded by the selected certificate profile |
| How should different holder keys be handled? | One shared holder key for credentials sent over DIDComm. A mobile driver's licence has its own device key and a photo ID has none. Both are linked by matching name and birth date |
| How does a mobile driver's licence get in? | Decided. On the CA's web page, by the ISO/IEC 18013-7 methods that the policy requires. Not over DIDComm |
| Can a person use a physical ID? | Decided. Yes, a government photo ID, checked on the CA's page. An offer can accept it beside a mobile driver's licence, and it can be linked to a newsroom authorization in the same way |
| How do we know the person is present? | Decided. With a mobile driver's licence or a government photo ID, a live comparison with its portrait, or a check by an agent. The images are deleted |
| Does a verifiable credential need a presence check too? | Decided. Yes, when it is identity evidence. It has to contain a photo. Added to [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16) |
| Which public fields are allowed? | Decided. Stricter than the policy: no address, ID number or email in the subject, and no job title for an individual yet |
| How does an organization approve a certificate? | As enterprise RA, with a signed authorization held by the person |
| Who issues the first sponsor authorization? | Decided. [AUTRA](#autra-as-the-first-sponsor). In the demonstration its membership card counts as the authorization, which the policy wouldn't allow |
| What replaces email in Sign-off? | A DID of any supported method that lists the certificate's key, named in the certificate if the applicant asks. Use a separate DID, key and certificate for each pseudonym |
| What happens to the `agent` profile? | Decided. Keep it outside the policy under its own policy OID |
| How should qualifications be communicated? | Verified standard fields where permitted, documented policy identifiers for additional eligibility checks |
| When is a new protocol version required? | Decided. Update revision 3 in place, because no 1.0 wallet exists yet. Use a new major version and PIURI for incompatible changes after the first release to others |
| What remains experimental? | Everything that relies on an unmerged policy pull request, non-email identities, pseudonym privacy, final EKU and SAN choices, and ongoing credential monitoring pending review |
