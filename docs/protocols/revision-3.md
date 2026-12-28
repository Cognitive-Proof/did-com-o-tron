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
| direct | asset, assertions, role?, consent?, signer_key? | thumb, consent?, agreement? |
| delegated | asset, assertions, delegation, role?, consent? | thumb, delegation, consent?, agreement? |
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
| sign-request | alg, to_be_signed | payloads required by content and assurance level, asset-layout for verified levels |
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

## Enrollment

| Message | Body | Attachments |
|---|---|---|
| request | profile, identifier, key, proofing, renews? | csr |
| challenge | ca_did, nonce, method, alg, sent_to for email-code, presentation for presentation | — |
| response | nonce, code for email-code, presentation_thid for presentation | — |
| status | state, fingerprint | — |
| issue | serial, not_after, assurance? | chain |
| ack (applicant accepts issue on request thread) | serial | — |
| ack (CA confirms publication on revoke thread) | serial | — |
| revoke | serial, reason? | — |
| decline | reason? | — |

For presentation require [presentation binding](cawg-cert-enroll-1.0.md#presentation-binding).
The pending record is local CA state. Never send it as an extra body field.

## Transitions

Each arrow requires successful validation. Refuse out-of-order transitions.
Report Problem messages follow the family profile. A terminal failure, decline or
expiry cancels pending work on all linked threads. Never undo committed effects on
timeout. Local cancellation before commit stops processing and reports failure to peers.

| Operation | Allowed sequence |
|---|---|
| Enrollment or renewal | request → challenge → response → optional pending status → issue → ack. A retryable code error returns to waiting for response. Pending confirmation blocks issue. Either party may decline before issue. |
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

Run the [exchange vectors](revision-3-vectors/README.md) alongside the checks below.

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
| created_time 60 seconds ahead, then 61 | Accept, then reject |
| Reply expires after the opening message | Reject |
| Challenge without ca-proof, or with one by another DID | Refuse, send no code or presentation |
| Real CA's challenge passed on over another connection | Refuse, the statement names other DIDs |
| Email names another key fingerprint than the wallet shows | Person does not confirm, no code sent |
| Presentation audience differs from ca_did | Refuse to present |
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
| Explicit public card, matching keys, proof only | Publish verified name and holder DID, keep card private |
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
