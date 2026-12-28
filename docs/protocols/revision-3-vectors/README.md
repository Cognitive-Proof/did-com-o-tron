# Revision 3 offline exchange vectors

Run from the repository root with Python 3.11 or later in a virtual environment.

```sh
python -m pip install base58==2.1.1 cbor2==6.3.0 cryptography==51.0.1 'jsonschema>=4.20,<5'
python scripts/check_revision3.py
```

Use `python scripts/revision3.py --write` only to regenerate the thirteen generated JSON files.
Keep the original JPEG and the hand-authored recovery cases as inputs.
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
| [Renewal](renewal.json) | Preload the enrollment leaf, serial 10 hex. Require both proofs on the same statement. Return the new serial 11 hex. |
| [Remote](remote.json) | Hold the first grant pending. Check both proofs before returning the same countersigned VC on each thread. |
| [Public](zcap-public.json) and [pseudonymous](zcap-pseudonymous.json) | Certificate-backed choices with one and two grant proofs respectively. Verify the signed caveat against the request, and its status DID against the requester and status documents. Require the exact four-entry context. Reject a missing `statusListIssuer`, one on another host, or a key listed in both documents. |
| [Revoke](revoke.json) and [withdraw](withdraw.json) | Load the stored authority. Require exactly the identifier from the triggering message in the reply. |
| [Agreement](agreement.json) | Hash decoded salt and canonical agreement. Reject a different algorithm or malformed digest. |
| [Preview](direct-preview.json), [verified asset](direct-asset.json), [verified asset and assertions](direct-all.json) | Inspect progressively more evidence against [original.jpg](original.jpg). Verify the COSE signature, assertion references when supplied and separate full-file digests. |
| [Recovery](recovery.json) | Drop the named committed reply. Resend the named message at expiry plus one second. Expect identical reply plaintext and no second effect. Change its body under the same ID and expect rejection. |

The checker verifies fixtures and models a receipt lookup. Test persistence and
exactly-once effects separately against a running receiver. The nested presentation
is the decoded proof result. Transport, live status retrieval, external JSON-LD
contexts and ICA issuance are outside this harness. The JPEG uses a reserved APP11
slot and an opaque `output_sample` for hashing. It contains no signed C2PA claim.
These samples cannot establish file verification or test a renderer.
