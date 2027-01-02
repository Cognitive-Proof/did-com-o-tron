# Revision 3 offline exchange vectors

Run from the repository root with Python 3.11 or later in a virtual environment.

```sh
python -m pip install base58==2.1.1 cbor2==6.3.0 cryptography==51.0.1 'jsonschema>=4.20,<5'
python scripts/check_revision3.py
```

Use `python scripts/revision3.py --write` only to regenerate the generated JSON files.
Keep the original JPEG, the hand-authored recovery cases and [citizen-card.json](citizen-card.json) as inputs.
All keys and certificates are deterministic public test material. Never trust them outside tests.
The generator's JSON serializer covers the restricted values used here only.

## Inputs and expected results

For each request supply the invitation ID formed by appending `-invitation` to
its ID. The remote agent has its own invitation. The remote opening lasts 900
seconds, acceptance 600 and replies 300. Retain both receipts through the later
opening deadline plus 24 hours. The highest assurance sample signs the reverse
reference order. Both orders must validate without reordering signed bytes.

The signer unit test uses the wallet leaf and signed DER CRLs in trust.json at
the fixture clock. Run `cargo test -p signer --lib complete_crl_decisions`
to exercise current, revoked, missing, stale, future and tampered evidence.

Use a fresh receiver per case at the clock in [trust.json](trust.json).
Treat peer values as opaque authenticated endpoints. Supply the test root, the requester,
status and CA documents, and an active status decision from the harness. Only the objects in
`messages` are DIDComm plaintext. Process them in order and expect success
within the stated scope. The outer fields supply test state.

| File | Checks |
|---|---|
| [Enrollment](enrollment.json) | Verify the `ca-proof` on the challenge against the CA document before anything else. Verify the email credential and holder presentation against the pending record. The holder and CSR keys differ. Reject a different parent, audience, peer, nonce, CSR or signed response naming another presentation. |
| [Certificate revoke](cert-revoke.json) | Preload enrollment serial 10 hex. After publication expect a serial-only CA ack on the revoke thread. Reject a different serial, direction or thread. |
| [Certificate revoke by the CA](cert-revoke-ca.json) | Load the stored `ca_did`, serial and peer. Verify the proof against the CA document. Reject a key it does not list, another CA's DID or another peer. No ack. |
| [Email code](email-code.json) | `email` is what the CA sent. Its domain and key fingerprint match the challenge and the CSR key. Reject a different fingerprint before sending the code. |
| [Renewal](renewal.json) | Preload the enrollment leaf, serial 10 hex. Require both proofs on the same statement. Return the new serial 11 hex. |
| [Remote](remote.json) | Hold the first grant pending. Check both proofs before returning the same countersigned VC on each thread. |
| [Public](zcap-public.json) and [pseudonymous](zcap-pseudonymous.json) | Certificate-backed choices with one and two grant proofs respectively. Verify the signed caveat against the request, and its status DID against the requester and status documents. Require the exact five-entry context and the disclosure caveat that fits the attribution and evidence. Reject a missing `statusListIssuer`, one on another host, or a key listed in both documents. |
| Card-backed [public](zcap-card-public.json) and [pseudonymous](zcap-card-pseudonymous.json) | The same choices with a name card. The holder is unlinked, so the ack has a `link_url` on the service's host. The public ZCAP has the card's digest in its disclosure caveat. The pseudonymous one names neither the holder nor the card. |
| [Card evidence](card-evidence.json) | ICA credentials, decoded, each with the [outcome](../cawg-zcap-delegation-1.0.md#outcomes) a file verifier must report. See below. |
| [Identify](identify.json) | A card answers. Its subject is `signer_key`, and its issuer and type are in `cards`. |
| Cosign by the [issuer](cosign-issuer.json), then the [participant](cosign-participant.json) | The first has no proof on the credential and is answered with a certificate. The second carries the first's proof and is answered with a card, in the new proof's `signerIdentity`. Check the agreement, the binding and that only one proof was added. |
| [Revoke](revoke.json) and [withdraw](withdraw.json) | Load the stored authority. Require exactly the identifier from the triggering message in the reply. |
| [Agreement](agreement.json) | Hash decoded salt and canonical agreement. Reject a different algorithm or malformed digest. |
| [Preview](direct-preview.json), [verified asset](direct-asset.json), [verified asset and assertions](direct-all.json) | Inspect progressively more evidence against [original.jpg](original.jpg). Verify the COSE signature, assertion references when supplied and separate full-file digests. |
| [Direct with consent](direct-consent.json) | Check the private agreement against its digest, the binding and the subject email. The `request` already has the layout and hard binding, so the wallet can check the asset before it consents. Change either one, or the consent's binding, and expect no proof. The `sign-request` doesn't repeat them. The request has the issued credential and the reply the finished one. The `cawg.consent` payload holds the cosigned credential. |
| [Delegated](delegated.json) | The agent of [Remote](remote.json) signs and consents for the principal. The grant and the consent have the same domain. With an `asset` grant expect a refusal. Uses are compared by exact name with the grant. The `cawg.delegation` and `cawg.consent` payloads hold the approved credentials. A `notice` follows on its own thread. |
| [Recovery](recovery.json) | Drop the named committed reply. Resend the named message at expiry plus one second. Expect identical reply plaintext and no second effect. Change its body under the same ID and expect rejection. Repeat the ZCAP and [Remote](remote.json) cases with a receiver whose grant was revoked after the lost ack: expect the same ack, and a grant that stays revoked. |

## Card evidence

[card-evidence.json](card-evidence.json) has the trusted time of signing, the card issuers and root that the verifier trusts, their
DID documents, and the cases. `later` is what the verifier finds at `checked_at`: the name card's status list and revocation date, and the CRL. `"unavailable"` is one that can't be
fetched, the CRL included, and `null` for the date means that there is none (404). `supplied` stands in for the list of the
Citizen Card's issuer, whose key is gone. A case may have its own `later`, which replaces only the members it has. Each `credential` is
the payload of an ICA credential whose COSE signature, issuer and
time stamp are taken as checked. The ZCAP and invocation in it have real signatures, also where the case is invalid, so
that only the stated reason decides.

[citizen-card.json](citizen-card.json) is a card of the real Citizen Card type with a derived `ecdsa-sd-2023` proof, showing
the name only. It fits the [schema](../../../schemas/card-evidence.schema.json) for its type. Its issuer is an example, and the issuer's key was thrown away. The Python checker doesn't check
`ecdsa-sd-2023` proofs: for the one case that has a changed card it relies on the digest. To check the proof, with
[utopia-didcomm-kit](https://github.com/Cognitive-Proof/utopia-didcomm-kit) built:

```sh
node scripts/citizen_card.mjs ../utopia-didcomm-kit ../utopia-citizenship
```

The checker verifies fixtures and models a receipt lookup. Test persistence and
exactly-once effects separately against a running receiver. The nested presentation
is the decoded proof result. Transport, live status retrieval, external JSON-LD
contexts and ICA issuance are outside this harness. The JPEG uses a reserved APP11
slot and an opaque `output_sample` for hashing. It contains no signed C2PA claim.
These samples cannot establish file verification or test a renderer.
