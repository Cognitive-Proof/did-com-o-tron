# Revision 3 wire requirements

These compact schemas are normative. Apply the [common envelope and proof rules](cawg-didcomm-common-1.0.md)
and the named profile's field types and validation rules. Each row lists required fields.
A question mark marks an optional field. Reject unlisted body fields, attachment IDs,
duplicate JSON names and duplicate attachment IDs. Add required proofs from the common
table to each attachment column. A dash means none. Examples in profiles are excerpts.

## Sign-off requests

Every request has mode, purpose, requester_did, challenge and x509. An asset requires
format, sha256 and thumbnail pointing to thumb, with optional active_manifest.
Cosign also requires binding. For direct and delegated include consent and its matching
attachment together. Require agreement whenever privateTermsDigest is present.
For batch cosign use agreement-N for each credential-N with private terms and apply
the same display and digest checks. Number credentials consecutively from zero.

| Mode | Additional body fields | Attachments |
|---|---|---|
| direct | asset, assertions, role?, consent?, signer_key? | thumb, consent?, agreement?, with a consent also asset-layout and hard-binding payload together if supplied |
| delegated | asset, assertions, delegation, role?, consent? | thumb, delegation, consent?, agreement?, with a consent also asset-layout and hard-binding payload together if supplied |
| delegate (VC) | delegation without principal | — |
| accept | delegation with principal | delegation, principal_x5c |
| delegate (ZCAP) | delegation with format zcap, cards, signer_key? | — |
| identify | cards?, signer_key? | — |
| cosign | asset, cards?, signer_key? | thumb, credential-N (one or more), agreement-N?, asset-layout and hard-binding payload together if supplied |

## Sign-off replies and independent threads

| Message | Body | Attachments |
|---|---|---|
| consent | challenge, signer_key | x5c for certificate answers, card for card identify, credential-N for cosign, consent if requested, delegation for delegated |
| grant (VC) | challenge, signer_key | x5c, delegation |
| grant (ZCAP) | challenge, attribution, signer_key, principal_key | delegation and exactly one of card or x5c |
| acceptance | challenge, grant_id, signer_key | delegation, x5c |
| sign-request | alg, to_be_signed | payloads required by content and assurance level, asset-layout for verified levels, but nothing that the request already carried |
| signature | signature | — |
| ack (signed file) | status, identity_label, manifest_label, asset_sha256, grant_id for delegated | identity |
| ack (identify or cosign) | status signed | — |
| ack (granted) | status, grant_id, attribution and delegation_url for ZCAP, link_url for unlinked card | delegation for VC only |
| ack (revoked) | status, grant_id for principal revoke or consent_id for withdraw (exactly one) | — |
| revoke | grant_id, reason?, request_id for requester only | — |
| withdraw | consent_id, reason? | — |
| notice (VC) | grant_id, asset_sha256, manifest_label, signed_at, agent | — |
| notice (ZCAP) | grant_id, invocation_id, hard_binding, role, signed_at, agent | — |
| decline | reason? | — |

Use the [asset digest definitions](cawg-signoff-1.0.md#asset-digests) for all modes.
Require the [status authority](cawg-didcomm-common-1.0.md#status-authority) in the request and in the signed
capability or credential. The [component schemas](../../schemas/revision-3.schema.json)
define status, presentation state, file digests and revoked replies. Validate
the corresponding fragment and enforce cross-message equality separately.

ZCAP attribution MUST be `public` or `pseudonymous`. Apply the
[choice and key rules](cawg-zcap-delegation-1.0.md#attribution) and echo the
signed selection unchanged in the granted ack. The request cannot set it.
Only the ZCAP grant and its granted ack carry this DIDComm body field.
A public grant requires only `proof` as a proof attachment. A pseudonymous grant
requires both `proof` and `principal-proof`. Both carry the signed capability.
The capability MUST have a [disclosure caveat](cawg-zcap-delegation-1.0.md#disclosure-caveat) with the same
attribution, this service as `delegationService` and, for a public grant, the digest of the attached card or whole `x5c` array.

## Enrollment

| Message | Body | Attachments |
|---|---|---|
| request | profile, identifier, key, proofing, renews?, offer?, did? only with offer | csr |
| challenge | ca_did, nonce, method, alg, sent_to for email-code and, with an offer, for every method but renewal when an email was asked for, presentation for presentation, offer exactly when requested, page exactly when a document (a licence or a government photo ID) was accepted on the CA's page. With an offer, presentation includes request_sha256 | — |
| response | nonce, code when the challenge has sent_to, presentation_thid for presentation | — |
| status | state, fingerprint | — |
| preview (only with an offer) | nonce, offer, certificate, agreement, presentation_thid for presentation | agreement |
| approval (only with an offer) | nonce, preview_sha256 | — |
| issue | serial, not_after, assurance? | chain |
| ack (applicant accepts issue on request thread) | serial | — |
| ack (CA confirms publication on revoke thread) | serial | — |
| revoke | serial, reason? | — |
| decline | reason? | — |

For presentation require [presentation binding](cawg-cert-enroll-1.0.md#presentation-binding).
`page` in the challenge is an array with the one query id. The pending record is local CA state. Never send it as an extra body field.
With an offer apply the [offer](cawg-cert-enroll-1.0.md#offers) and [evidence](cawg-cert-enroll-1.0.md#evidence) rules too.
The [schemas](../../schemas/revision-3.schema.json) `$defs/offer`, `$defs/preview` and `$defs/approval` define those bodies.
A peer that doesn't support offers rejects the unlisted field. Never retry the same request without it.

## Transitions

Each arrow requires successful validation. Refuse out-of-order transitions.
Report Problem messages follow the family profile. A terminal failure, decline or
expiry cancels pending work on all linked threads. Never undo committed effects on
timeout. Local cancellation before commit stops processing and reports failure to peers.

| Operation | Allowed sequence |
|---|---|
| Enrollment or renewal | request → challenge → response → optional pending status → issue → ack. A retryable code error returns to waiting for response. Pending confirmation blocks issue. Either party may decline before issue. |
| The same, with an offer | request → challenge → response → optional pending status → preview → approval → issue → ack. A new preview cancels the last one and returns to waiting for approval. Without a valid approval there is no issue. An expired preview ends the operation unless a new one was sent first. |
| Direct or delegated | request → consent → sign-request → signature → signed ack. A missing ack leaves file inclusion unknown. |
| Identify or cosign | request → consent → signed ack |
| Local VC grant | request → grant → local acceptance → granted ack |
| Remote VC grant | request → grant → pending. Separate accept request → acceptance → atomic approval of both threads → granted ack on each. Future grants wait for validFrom and fresh checks. |
| ZCAP | request → grant → granted ack. Pending link and active authority are distinct from receipt. |
| Applicant certificate revoke | revoke → published revocation → CA ack with serial only |
| Principal revoke, withdraw | request of the corresponding type → published revocation → revoked ack |
| CA or requester notification, notice | authenticated notification → recorded, no response |

## Recovery

1. Persist outbound plaintext before delivery. Retry the same plaintext in fresh
   authcrypt envelopes. Authenticate the peer before looking up the peer pair,
   family, thread and message ID. Compare the complete JCS plaintext.
2. Reject changed content under an existing ID. On exact match return the stored
   response before checking expiration or challenge reuse. For pending work resume
   the same operation or return existing pending status. Never repeat a prompt,
   code delivery, signature, issuance, grant activation or revocation.
3. On a miss enforce all deadlines, state, proofs and single-use checks. Serialize
   processing per operation, including replacement IDs. Persist the outcome and
   outbound messages atomically with the state change. For external effects use a
   durable operation ID and reconcile uncertain results before proceeding.
4. Retain receipts through at least 24 hours after the opening request expires
   (for linked threads use the later deadline). Stop automatic retries then.
   A returned expired response may reconcile a previously committed result only.
   Never use it to authorize new work. Keep terminal state sufficient to prevent
   replay after receipt eviction. On uncertainty reconcile with the CA or service
   before replacement. An old receipt never establishes current authority.

## Interoperability checks

Run the [exchange vectors](revision-3-vectors/README.md) alongside the checks below. The vectors
don't cover offers, previews, approvals or DID principals yet.

Use the [signed notification fixture](revision-3-fixture.json) at its supplied
clock with the indicated authenticated peers and stored grant. Peer identifiers
are opaque test values. Resolve the requester from the supplied document.
Verify the detached JWS over the base64url-encoded JCS statement using EdDSA.
Run each mutation independently against a fresh receiver unless stated otherwise.

| Input | Required result |
|---|---|
| Unchanged notification | Accept notification, independently check status, no ack |
| Change created_time, expires_time or add pthid without updating proof | Reject statement mismatch |
| Remove method from assertionMethod | Reject key binding |
| Same ID and changed reason after acceptance | Reject changed replay |
| Exact duplicate after expiry within retention | No second effect |
| Remove statusListIssuer from a delegation | Reject schema, unknown authority |
| List issuer differs from the signed statusListIssuer | Refuse use even if the list reports active |
| Status DID on another host, or equal to the requester DID | Refuse before approval |
| Same key in the requester and status documents | Refuse before approval |
| Request or revocation notice signed by a status key | Reject key binding |
| Status key rotated, lists signed again | Existing grants stay usable |
| List still signed by a removed status key | Unknown, refuse new use |
| Consent status without statusListIssuer | Reject schema |
| Renewal with the status entry of an earlier grant | Refuse before approval if the wallet knows it, service never assigns it |
| Grant without a disclosure caveat, with two, or with the earlier four-entry context | Refuse delegation-invalid |
| Disclosure caveat with another attribution than the body, or another digest than the attached card's | Refuse delegation-invalid |
| Pseudonymous disclosure caveat with a digest | Refuse delegation-invalid |
| Card grant in either mode whose card also discloses a birth date, or has an extra member in its status entry or proof | Refuse untrusted-cert |
| ICA credentials in the [card evidence vector](revision-3-vectors/card-evidence.json) | The stated outcome for each |
| Card revoked after signing, every other check passes | Confirmed, with the current status shown separately |
| Card or certificate revoked before signing, and the service put a good list from before that in the file | Invalid |
| Card revoked, issuer publishes no date | Undetermined |
| Card of an untrusted issuer, and with another name | Invalid, not Undetermined |
| Missing time stamp, or an ICA issuer the verifier doesn't trust | Delegation unconfirmed, no outcome for the person |
| Invocation after the grant message's expires_time, within the ZCAP's dates | Accept |
| Disclosure caveat for another delegation service | Refuse delegation-invalid. In a file, Invalid |
| A second entry in verifiedIdentities, or a username, uri, address or other member in the first | Invalid, in every mode |
| Card revoked, and its revocation date is for another index, or not signed by the card's issuer | Undetermined |
| Card not revoked by the status list | The verifier doesn't ask for a revocation date |
| Not revoked, in a list from before signing | Provisionally confirmed |
| Not revoked, in a list dated after signing whose proof was made before it | Provisionally confirmed |
| Revoked in a list from before signing, with a date after signing | Undetermined |
| CRL can't be fetched, every other check passes, then with another name | Undetermined, then Invalid |
| Certificate for `emailProtection` only | Invalid |
| Invocation with an action the ZCAP doesn't grant or another than the file's role, or from before the ZCAP was signed | The delegation is invalid |
| File from before the disclosure caveat, with a card or certificate | Invalid |
| Identity consent under an asset grant, or asset consent under an identity grant, same production and uses | Refuse out-of-scope. In a file, `cawg.delegation.consent.domain_in_scope` fails |
| Withdrawal by the agent, whose only current grant with consent.withdraw is for another production or domain | Refuse out-of-scope, the consent stays |
| Consent request with an asset-layout that doesn't match the original, the hard binding or the consent | Refuse payload-mismatch, no participant proof is released |
| Consent request without asset evidence, and the person requires a verified asset | The same |
| Issued consent credential with two proofs, or finished with one | Refuse consent-tampered |
| Two people's cards under one holder key, one of them linked | Grants with the other card stay inactive until it is linked to its own account |
| Invocation with another context than its ZCAP | Refuse. In a file, the delegation is invalid |
| Certificate for a DID of over 64 characters, without a common name | Confirmed, with the DID as the name |
| Grant without a disclosure caveat, no record of how it was given | Issue nothing |
| Revoked grant, its original message sent again | The stored ack, and the grant stays revoked |
| Card grant whose card is not linked | Store the grant, issue nothing |
| Sign-in answer for another client, or of another sign-in | No link, grant stays inactive |
| New certificate with the same email address as an earlier grant's | No access to the earlier grant |
| created_time 60 seconds ahead, then 61 | Accept, then reject |
| Reply expires after the opening message | Reject |
| Challenge without ca-proof, or with one by another DID | Refuse, send no code or presentation |
| Request with an offer, challenge without it or with another digest | Wallet refuses offer-changed, sends no evidence |
| Challenge by another CA the person trusts, with the same offer digest | Wallet refuses ca-unverified, sends no code or presentation |
| The same, by another DID on the host of the offer's CA | The same |
| Two credentials under one key, of two people | Refuse proofing-failed |
| Preview 30 seconds after the wallet's own calculation, lifetime set by max_days | Accept, calculated from the preview's not_before |
| Preview whose not_before is over an hour before the request, or after the preview | Refuse preview-mismatch |
| Licence or photo ID alone, and an email asked for | Challenge with enrollment and sent_to. No preview without both the code and the fingerprint |
| Request with an offer the CA lacks | Refuse unsupported-offer. No certificate on mailbox control instead |
| Nested presentation request differs from request_sha256 | Wallet refuses to present |
| Document accepted on the page, request with another offer | Refuse offer-changed |
| Invitation of a page check used twice, or after 30 minutes | Refuse enrollment-not-found |
| Licence response made for another origin or nonce | The page refuses it, no invitation |
| Document valid, but the presence check fails or wasn't done | No invitation |
| Uploaded image, copy or screen instead of a government photo ID held live | No invitation |
| Employee, student or press card as a photo ID, or an accepted type from a jurisdiction the offer doesn't list | No invitation |
| Expired government photo ID | No invitation |
| Identity credential valid, but the request didn't start from the page | Refuse enrollment-not-found |
| Identity credential valid, but the person doesn't match its photo | Refuse proofing-failed, no preview |
| Identity credential without a photo | No request. A CA that receives one refuses proofing-failed |
| Person refuses facial comparison | Offer a check by an agent |
| Document accepted, but the fingerprint isn't confirmed on the page | Refuse not-confirmed, no preview |
| Document and authorization with different birth dates, or names that differ beyond case and spacing | Refuse proofing-failed |
| Nested request asks for a document | Wallet refuses to present |
| Two credentials bound to different holder keys, same name | Refuse proofing-failed |
| Employment credential alone, or one offered as an authorization | Refuse proofing-failed |
| Credential revoked between response and approval | No issue |
| Preview without ca-proof, or by another CA | Refuse, no approval |
| Approval of a replaced preview, or by a key other than the CSR key | Reject, no issue |
| Offer, but issue without an approval | Applicant rejects the certificate |
| Leaf has a subject, SAN, EKU, policy or validity that differs from the preview | Applicant rejects chain-mismatch, sends no ack |
| Exact replay of the approval after issue | Same serial, no second certificate |
| Certificate names a DID that doesn't list the key | Refuse did-mismatch before issue |
| CSR key certified before, for the same person or another | Refuse key-reused |
| Grant or consent by did:key, certificate without an email, matching leaf key | Accept |
| The same with a DID that another key controls | Refuse did-mismatch |
| DID principal, but the certificate has an email | Refuse email-mismatch |
| DID document drops the key after the grant | Refuse new use. Earlier files keep their evidence |
| DID can't be resolved at use | Refuse did-unavailable |
| Real CA's challenge passed on over another connection | Refuse, the statement names other DIDs |
| Email names another key fingerprint than the wallet shows | Person does not confirm, no code sent |
| Presentation audience isn't ca_did without an offer, or `didcomm:` and ca_did with one | Refuse to present |
| Capability with a missing, extra or reordered context | Refuse delegation-invalid |
| Expired CRL, unavailable evidence or revoked leaf | Refuse new signing in all three cases |
| Matching cosign VCs but different asset.binding | Refuse before signing |
| Revoke pending ZCAP then link holder | Remain revoked |
| Drop issue or either granted ack and replay triggering response | Same serial or grant and same receipt |
| Fifth wrong code on one challenge | End that exchange. A challenge on another connection for the same mailbox still works |
| Resend, or request for the same mailbox, on another connection | The first connection's code still works |
| Fourth code delivery for a mailbox within an hour, over all connections | Long code, not a refusal |
| Renewal acked | Old certificate not revoked, grants that rely on it still work |
| Second renewal of the same serial with a new request | Refuse renewal-refused |
| CA revocation notice by a key the stored ca_did does not list, or by the CA of another certificate | Reject key binding |
| consent or acceptance without proof, or with one by a key other than signer_key | Reject key binding |
| Withdraw naming an unknown consent, or signed by an unrelated key | Same key-binding reply for both |
| ZCAP certificate default, matching leaf and principal, proof attachment only | Public after approval, retain certificate key |
| Card presented without a holder selection | No grant, including at renewal |
| Explicit public card, matching keys, proof only | Publish the verified name, the holder DID and the approved card. Keep the DIDComm messages and the account private |
| Public grant with an extra principal-proof or different keys | Reject |
| Pseudonymous card or certificate, fresh key and both proofs | Publish fresh principal DID, keep identity private |
| Pseudonymous principal reused or missing second proof | Reject |
| Missing ZCAP grant attribution or changed selection after signing | Reject, never default on receipt |
| Pseudonymous grant with name required by ICA issuer | Refuse, never switch to public |
| Certificate-backed VC grant with attribution field | Reject unexpected field. VC delegation is public. |
| Requester sets attribution in a ZCAP request | Reject before prompting |
| Granted ack differs from the signed ZCAP selection | Reconcile without changing disclosure |
| Pseudonymous grant uses private identity DID as public agent | Reject before publication |
| Renew pseudonymous card grant as public | Require new selection and grant. Keep earlier attribution unchanged. |
| Revoke after deleting a pseudonymous key | Verify original signer_key and check authority |
| Public certificate ZCAP in a file | Verify ICA evidence and principal chain separately from the agent |
