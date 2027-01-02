# CAWG Certificate Enrollment Manifest 1.0

**Status:** first draft, for review. Nothing implements it yet.
**Format identifier:** `https://cawg.io/protocols/cawg-cert-enroll/manifest/1.0` (provisional)

A manifest is the machine-readable form of an [offer](cawg-cert-enroll-1.0.md#offers): one kind of certificate that a CA issues,
the evidence it needs, and exactly which verified values become public. A wallet uses it to tell, before
it contacts the CA, whether the person qualifies and what their certificate would say.

It doesn't depend on DIDComm. [Certificate Enrollment](cawg-cert-enroll-1.0.md) is the only protocol that uses it so far.

| File | Holds |
|---|---|
| [Schema](../../schemas/cawg-cert-enrollment-manifest.schema.json) | The structure. Normative, together with the [rules](#rules-the-schema-cant-check) below |
| [individual.json](manifest-examples/individual.json), [journalist.json](manifest-examples/journalist.json) | Valid manifests |
| [individual-licence.json](manifest-examples/individual-licence.json), [journalist-licence.json](manifest-examples/journalist-licence.json) | The same two with a [mobile driver's licence](#mobile-drivers-licence) or a [government photo ID](#government-photo-id) |
| [invalid.json](manifest-examples/invalid.json) | Changes to those that make them invalid, and why |
| [evaluate.json](manifest-examples/evaluate.json) | Credentials, and the result a CA and a wallet must both reach |

Check them from the repository root with `python scripts/check_manifest.py` (it needs `jsonschema`). Everything in the examples is synthetic.

## Query language

The evidence is requested with the Digital Credentials Query Language (DCQL) of
[OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-6), unchanged. No new query syntax was needed. This version adds one `format` value of its own, `photo-id`, which never goes over DIDComm.

| Need | DCQL | DIF Presentation Exchange |
|---|---|---|
| Several credentials, and alternatives | `credentials`, `credential_sets` | `input_descriptors`, `submission_requirements` |
| Name single claims, for selective disclosure | `claims` | `constraints` |
| Rules both sides evaluate alike | Paths and exact values only | JSONPath and embedded JSON Schema: larger, and harder to evaluate alike |
| Over DIDComm | [RFC 0882](https://github.com/decentralized-identity/aries-rfcs/tree/main/features/0882-dcql-presentation-attachment) (proposed) | RFC 0510 |

DCQL has no way to say which issuer is acceptable by DID, what a credential proves, how old a check may be or what becomes
public. The manifest adds those beside the query, never inside it.

## Example

The journalist offer, shortened. See the [full file](manifest-examples/journalist.json).

```jsonc
{
  "manifest": "https://cawg.io/protocols/cawg-cert-enroll/manifest/1.0",
  "id": "https://ca.example/offers/journalist",
  "version": "1",
  "ca": "did:web:ca.example",
  "test": true,
  "valid_from": "2026-12-01T00:00:00Z",
  "valid_until": "2027-06-01T00:00:00Z",
  "title": "Newsroom journalist",
  "summary": "Shows your name, your newsroom and your job title in everything you sign.",
  "practice_statement": "https://ca.example/cps",
  "certificate": {
    "type": "sponsor", "eku": ["1.3.6.1.5.5.7.3.36"], "policies": ["2.25.1001"],
    "max_days": 365, "email": "never", "did": "optional"
  },
  "proofing": "credentials",
  "page": "https://ca.example/enroll/journalist", "presence": ["face", "agent"],
  "query": { "credentials": [ /* identity, newsroom, press */ ], "credential_sets": [ /* … */ ] },
  "evidence": {
    "identity": { "kind": "identity", "issuers": [ /* … */ ], "verified_at": ["…"], "max_age_days": 366, "portrait": ["…"] },
    "newsroom": { "kind": "authorization", "authorizes": ["credentialSubject", "authorizes"], "issuers": [ /* … */ ] },
    "press":    { "kind": "supplementary", "issuers": [ /* … */ ] }
  },
  "same_person": "holder-key",
  "fields": [
    { "type": "commonName", "sources": [{ "credential": "identity", "path": ["credentialSubject", "name"] }] },
    { "type": "organizationName", "sources": [{ "organization": "name" }] },
    { "type": "organizationIdentifier", "sources": [{ "organization": "identifier" }] },
    { "type": "title", "sources": [{ "credential": "newsroom", "path": ["credentialSubject", "jobTitle"] }] }
  ],
  "agreement": { "version": "2026-12", "url": "https://ca.example/agreement", "sha256": "…" },
  "records": { "summary": "…", "url": "https://ca.example/privacy" }
}
```

## Members

Unknown members are an error everywhere except inside `query`, where DCQL says to ignore them. A later format gets a new identifier.

| Member | Meaning |
|---|---|
| `manifest` | The format identifier above |
| `id` | The offer's HTTPS URL, on the host of `ca`. The manifest is served there |
| `version` | Changes with every change to the content |
| `ca` | The CA's `did:web` |
| `test` | `true` for a CA that isn't in production. The wallet MUST show it |
| `valid_from`, `valid_until` | When new requests are accepted. An enrollment begun in time can finish later |
| `title`, `summary` | For people. They grant nothing and promise nothing: the wallet shows its own reading of the other members too |
| `practice_statement` | The CA's certification practice statement |
| [`certificate`](#certificate) | What is issued |
| `proofing` | `credentials`, for the query below, or `ca-check` for a check of the CA's own that the query can't describe (the `enrollment` method). See [proofing and method](#proofing-and-method) |
| [`query`](#query-and-evidence), `evidence`, `same_person`, `match` | The credentials. Only with `credentials`, and the first three are then required |
| `page`, `presence` | Where and how the CA checks that the person is [present](#presence). `presence` is required when the query has identity evidence. `page` is then too, and also with `professional_name` |
| `links` | Ties a [document](#documents) to other credentials, see [linking](#linking-a-document-to-other-credentials) |
| [`professional_name`](#professional-names) | How the CA checks a stage name or pen name. Required when there is a `pseudonym` field, and forbidden otherwise |
| [`fields`](#fields) | The public subject attributes and where each comes from |
| [`derived`](#derived-statements) | Policy OIDs added for a verified qualification |
| `agreement` | The subscriber agreement: `version`, `url` and the unpadded base64url SHA-256 of its exact bytes. The `preview` MUST carry the same version, digest and bytes |
| `records` | What the CA keeps and for how long, as `summary` and `url`. The wallet shows it before presenting |

### `certificate`

| Member | Meaning |
|---|---|
| `type` | `individual`, `sponsor` or `organization`, as in the [policy](https://github.com/decentralized-identity/cawg-certificate-policy) |
| `eku` | EKU OIDs. MUST NOT list `emailProtection`: it is added when the certificate has an email |
| `policies` | Policy OIDs in every certificate under this offer |
| `max_days` | Longest lifetime in days of 24 hours, at most 365, counted from the certificate's `not_before` |
| `email` | `never`, or `optional`: the applicant may ask for an email, which the CA verifies with `email-code` |
| `did` | `never`, or `optional`: the applicant may ask for a [DID](cawg-cert-enroll-1.0.md#a-did-in-the-certificate) |

The email and the DID are never the CA's choice, so an offer can't require one. The signing profile is always `participant`. It gives no
right to act for an employer or anyone else: that takes a Sign-off grant.

## Query and evidence

`query` is a DCQL query. In this version:

- `format` is `ldp_vc`, `vc+sd-jwt`, `dc+sd-jwt` or, for a [mobile driver's licence](#mobile-drivers-licence), `mso_mdoc`, with the `meta` that RFC 0882 requires. For a [government photo ID](#government-photo-id) it is `photo-id`. An `ldp_vc` MUST be a W3C 2.0 credential
  with an `eddsa-jcs-2022` proof.
- Every credential has `claims`. A path has only strings: no array indexes and no wildcards.
- `claim_sets`, `trusted_authorities`, `multiple` and `require_cryptographic_holder_binding` MUST be absent. Holder binding is therefore always required.
- Without `credential_sets` every credential is needed. A set with `required: false` is optional for the person.

A **combination** is one option from each required set, taken together. Rules below that say "every combination" hold for each of them.

`evidence` has one entry per credential in the query, under the same `id`:

| Member | Meaning |
|---|---|
| `kind` | `identity`, `authorization` or `supplementary`, as in [evidence](cawg-cert-enroll-1.0.md#evidence) |
| `issuers` | The accepted issuers. Each has an `id` (a DID, or an HTTPS URL for `dc+sd-jwt`), compared exactly. For a [document](#documents) it has a `jurisdiction` instead |
| `issuers[].basis`, `.source` | For `identity`: `government` or `audited`, and a URL that explains why the CA accepts the issuer |
| `issuers[].organization` | For `authorization`: the `name` and `identifier` of the organization, as the CA verified them |
| `portrait` | For `identity`, except a document: the claim with the person's photo, see [presence](#presence) |
| `authorizes` | For `authorization`: the claim that expressly authorizes the certificate. It MUST be in the query with exactly one value |
| `validates_person` | For `authorization`: `true` when the organization has itself verified the person's name as enterprise RA. Such a credential also counts as identity evidence |
| `verified_at`, `max_age_days` | The claim with the date the person was verified, and its greatest age, at most 825 days. Required for an `audited` issuer and with `validates_person`. The open policy change [#12](https://github.com/decentralized-identity/cawg-certificate-policy/pull/12) would lower the limit to 366 |
| `recheck_days` | The CA keeps checking this credential's status after issuance, at least this often. Losing it leads to [revocation](cawg-cert-enroll-1.0.md#changes-after-issuance). Without it the credential counts only at issuance and renewal |

Issuer, type, claims and `values` are matched by the wallet to avoid useless disclosure, and MUST all be checked again by the CA. DCQL itself says
a verifier can't rely on `values`. The status check can't be turned off.

`same_person` is `holder-key`: all credentials presented over DIDComm are bound to the same key, compared as key bytes. A licence
has a device key of its own and a photo ID has none, so a document is tied to the others by [`links`](#linking-a-document-to-other-credentials) instead.

`match` lists groups of claims that MUST be equal after [normalization](#values), for example a birth date that appears in two credentials. A group applies
to the credentials that were presented. It adds to `same_person` and never replaces it.

#### One person

One key doesn't mean one person: a wallet may keep the cards of two people under the same key, for example of a parent and a child. Without more, a press card of one
could add its qualification to the certificate of the other. So whatever can be presented together has to be tied together:

- Two credentials are tied if at least two groups in `match` name them both, one for the name and one for the birth date. A document is tied by `links`.
- In every selection, optional sets included, each credential is tied to every other, directly or through others in that selection.
- An issuer whose credential has no name and birth date can't be used beside another one.
- If they aren't equal, the CA refuses. The wallet sees that beforehand, and can leave out an optional credential.

## Presence

A licence shows that somebody unlocked the phone it is on, a credential that somebody controls a key, and a card that somebody holds it. None shows who. So whenever identity evidence is presented, the CA
compares the person, live, with the photo in it *(proposed, [#16](https://github.com/decentralized-identity/cawg-certificate-policy/pull/16) for credentials and [#21](https://github.com/decentralized-identity/cawg-certificate-policy/pull/21) for a licence. The policy already requires it for a photo ID)*.

- `page` is an HTTPS URL on the host of `ca`. The enrollment [starts there](cawg-cert-enroll-1.0.md#presence-check), and the check happens there.
- `presence` lists the methods:

| `presence` | The check |
|---|---|
| `face` | A live capture on the page, compared automatically, with measures against photos, recordings, masks and injected or synthetic images. An uncertain result goes to an agent |
| `agent` | A trained person compares them, by live video or in person |

- `agent` MUST always be listed. A person who can't or won't use facial comparison gets it without a worse outcome.
- Both members are required when the query has evidence of the kind `identity`, and forbidden otherwise, except that `professional_name` needs a `page` as well. A combination without identity evidence needs no presence check:
  an organization that sets `validates_person` on its authorization has to know the person, or do such a check itself.
- For a document the photo is `portrait`, with `intent_to_retain` set to `false`. In another credential, `evidence` names the claim in its `portrait` member.
  Its value is a `data:` URL with a JPEG or PNG image of at most 256 KB. Never fetch a photo from a link. A credential without a photo can't be used as identity evidence in this version.
- The photo never fills a field. The wallet shows that the CA will use the person's face, that nothing of it
  becomes public, and when it is deleted. The [presence check](cawg-cert-enroll-1.0.md#presence-check) has the rules for the images.

## Documents

A **document** is a [mobile driver's licence](#mobile-drivers-licence) or a [government photo ID](#government-photo-id). The person presents it on the CA's web page, never over
DIDComm. An offer can accept both, as alternatives, so that a person without the one can use the other:

```jsonc
"credential_sets": [{ "options": [["licence"], ["photo-id"]] }]
```

For both:

- The person presents it on the offer's `page`. The wallet opens that, or the person starts there. The
  [page check](cawg-cert-enroll-1.0.md#documents-on-the-cas-page) says what the page does.
- The kind is `identity` with the basis `government`. `verified_at`, `max_age_days` and `recheck_days` don't apply. A combination has at most one document.
- `jurisdiction` is an ISO 3166-1 country or ISO 3166-2 subdivision code.
- `expiry_date` and `portrait` are required claims. The address isn't needed, so it can't be asked for.
- Only `given_name` and `family_name` can fill a [field](#fields).
- The certificate ends no later than the start of `expiry_date`, in UTC.

### Mobile driver's licence

A mobile driver's licence (mDL) is an ISO/IEC 18013-5 document from a government authority. The policy already accepts it as identity evidence,
if it is requested by the methods of ISO/IEC 18013-5 and 18013-7. RFC 0882 binds an mDL to DIDComm in a way of its own, and few
phone wallets would hand one to another app. So the person presents it **on the CA's web page**, never over DIDComm.

```jsonc
"page": "https://ca.example/enroll/individual-licence",
"presence": ["face", "agent"],
"query": { "credentials": [{
  "id": "licence", "format": "mso_mdoc", "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
  "claims": [
    { "path": ["org.iso.18013.5.1", "given_name"] }, { "path": ["org.iso.18013.5.1", "family_name"] },
    { "path": ["org.iso.18013.5.1", "expiry_date"] }, { "path": ["org.iso.18013.5.1", "portrait"], "intent_to_retain": false }
  ]
}] },
"evidence": { "licence": { "kind": "identity",
  "issuers": [{ "jurisdiction": "US-CA", "basis": "government", "source": "https://ca.example/licences#us-ca" }] } }
```

- The CA takes the jurisdiction from the issuing authority certificate that the signature chains to, never from the
  licence's own data. `source` lists the accepted authority certificates and mDL versions.
- Only `given_name`, `family_name`, `birth_date`, `expiry_date`, `issuing_country`, `issuing_authority` and `portrait` can be
  requested. The licence number and driving privileges aren't needed, so they can't be asked for.
- The signed data around the licence (the MSO) can expire within weeks. It MUST be valid
  when the licence is presented, and doesn't limit the certificate.
- If the MSO names a status source, check it. Without one, the MSO's validity period is the only sign that the licence is current. The CA states in its practice statement how
  long a period it accepts.

### Government photo ID

A physical document with a photo that a government issued: the person holds it in front of the camera on the CA's page, or shows it to an agent in person. The
[policy](https://github.com/decentralized-identity/cawg-certificate-policy/) already accepts it as identity evidence.

```jsonc
{ "id": "photo-id", "format": "photo-id",
  "meta": { "document_types": ["passport", "driving-licence", "identity-card"] },
  "claims": [
    { "path": ["given_name"] }, { "path": ["family_name"] }, { "path": ["issuing_authority"] }, { "path": ["document_number"] },
    { "path": ["issue_date"] }, { "path": ["expiry_date"] }, { "path": ["portrait"], "intent_to_retain": false }
  ] }
```

- `document_types` lists what the CA accepts: `passport`, `driving-licence`, `identity-card` or `residence-permit`. Nothing else is possible, so a student, employee or press card
  isn't a photo ID here. An offer that accepts different types from different places has one query entry for each group, as alternatives.
- `jurisdiction` is the government that issued the document, as the CA established when it checked that the document is genuine. `source` lists the accepted documents, which the policy
  requires the CA to publish.
- Only the claims above and `birth_date` can be requested. All but the names and `birth_date` are required: the policy makes the CA record the issuer, the
  validity period and the number. They stay private. A document without one of them, or without an expiry, can't be used in this version.
- Values are those printed for people to read. Never take a name from the machine-readable lines, which shorten and transliterate it.
- Nothing in a physical document is signed for a computer to check, and there is usually no status to look up. The CA relies on examining it. The
  [page check](cawg-cert-enroll-1.0.md#government-photo-id-on-the-page) has the rules.
- Reading the chip of a passport or card isn't covered. The policy has separate rules for that, which make the CA record the photo.

### Linking a document to other credentials

A document with, say, a newsroom's authorization needs proof that both describe one person. `links` names the credential and where its name and birth date are:

```jsonc
"links": [{ "document": "licence", "credential": "newsroom",
  "given_name": ["credentialSubject", "givenName"], "family_name": ["credentialSubject", "familyName"], "birth_date": ["credentialSubject", "birthDate"] }]
```

1. All three MUST match the document. Compare names after [normalization](#values) and Unicode case folding, since many documents are all capitals.
   Compare the date as `YYYY-MM-DD`. Nothing else is ignored: a nickname or a missing middle name is a mismatch.
2. The linked credential speaks for the others that share its holder key. Whenever a document is presented with any other credential, at least one link MUST apply.
   If the query has two documents as alternatives, each one that is combined with other credentials needs its own link.
3. A mismatch is refused. The person gets the credential reissued with the name on the document. The CA doesn't decide that two names are close enough.

This is the name and birth date method of the open policy change [#17](https://github.com/decentralized-identity/cawg-certificate-policy/pull/17). The CA still has to
judge, in its practice statement, that they are enough to tell people apart among those the other issuer covers. An organization can avoid the comparison by checking the document itself and issuing
an authorization with `validates_person`.

### Proofing and method

The document comes first, on the page. What is left of the query goes over DIDComm. The CA names the document it accepted in the challenge's `page` member, and both sides work out the **remaining query**:

1. In each set that has an option with the accepted document, keep only those options. Remove the document from them. An empty option means the set is filled: drop the set.
2. In every other set drop the options that name a document. Drop an optional set without options left. A required one means that
   a document is missing: the CA refuses (`…enrollment-not-found`).
3. Keep only the credentials that a remaining option names. Without `credential_sets`, keep all but the document.
4. Leave out `credential_sets` when the original has none.

| What remains | `method` in the challenge |
|---|---|
| Nothing | `enrollment`, with `sent_to` if the applicant asked for an email |
| Only optional sets | `presentation` if the request's `proofing` lists it, otherwise `enrollment` |
| A required set | `presentation` |

With an email, every one of these challenges has `sent_to`, and the response has the `code`. The method stays the same.

Without a document the remaining query is the query itself, apart from step 2, and the method is `presentation`. With `ca-check` it is `enrollment`. If such
a check uses a person's ID, the rules for a [government photo ID](#government-photo-id) and for [presence](#presence) apply to it as well. A renewal that
reuses evidence has the method `renewal`.

## Professional names

A stage name or pen name rarely appears on an ID. An offer for one says so with `professional_name`, and the certificate then shows that name **instead of** the legal name, which only the CA knows
*(proposed, [#22](https://github.com/decentralized-identity/cawg-certificate-policy/pull/22))*. It replaces no other check: the person's identity is verified exactly as for a certificate with their legal name.

```jsonc
"page": "https://ca.example/enroll/professional-name",
"professional_name": {
  "methods": ["confirmation", "account"],
  "source": "https://ca.example/cps#professional-names"
},
"fields": [
  { "type": "commonName", "sources": [{ "professional_name": true }] },
  { "type": "pseudonym", "sources": [{ "professional_name": true }] }
]
```

| Member | Meaning |
|---|---|
| `methods` | How the CA can establish that the applicant is the person known by the name. At least one of those below |
| `source` | A URL that explains the evidence and methods the CA accepts |
| `claims` | Only with `enterprise-ra`, and then required: the `credential` and `path` of the claim with the name, for each authorization that can have it |

| `methods` | The applicant is the person known by the name, because |
|---|---|
| `confirmation` | a publisher, collective management organization, name registry or similar organization that knows both names confirms it |
| `account` | they control a website or account that the evidence of public use names as that person's |
| `enterprise-ra` | the organization that authorizes the certificate has it in its records. Only for `sponsor` |

- Whatever the method, the CA MUST also find public, independent evidence that the name is in use. The [check](cawg-cert-enroll-1.0.md#professional-name) has the rules, and the names a CA refuses.
- The person gives the name on the offer's `page`, not in the `request`. The wallet sees it first in the preview.
- `commonName` and `pseudonym` have the source `{ "professional_name": true }` and no other, so they are equal. Neither is `optional`. No other field can have that source.
- The given and family name on a document, and any name in a credential, are then private.
- If a credential in `claims` is presented, its value MUST equal the name, whichever method is used.
- An offer is for a legal name or a professional one, never for a choice between them. A CA that does both publishes two.
- With `ca-check` the fields have the source `record`. `professional_name` is still required, without `enterprise-ra`.

## Fields

Each entry is one subject attribute, in certificate order: `type`, `sources`, and optionally `max_length` and `optional`.

| Source | Value |
|---|---|
| `{ "credential": …, "path": … }` | That claim. It MUST be in the query |
| `{ "credential": …, "paths": [ …, … ] }` | Those claims in that order, joined by one space. Only for `commonName`: a document has the given and family name apart |
| `{ "organization": "name" }` or `"identifier"` | From the entry of the issuer of the presented authorization |
| `{ "professional_name": true }` | The [professional name](#professional-names) the CA verified. A wallet can't predict it and sees it first in the preview |
| `{ "record": true }` | What the CA verified itself, with `ca-check` only. A wallet can't predict it and sees it first in the preview |

With several sources, every one whose credential was presented MUST give the same value, or the CA refuses. If none gives a value, the field is left out when
it is `optional`, and otherwise the CA refuses.

| Type | `individual` | `sponsor` | `organization` | Longest |
|---|---|---|---|---|
| `commonName` | required | required | required | 64 |
| `givenName`, `surname` | allowed | allowed | no | 128 |
| `pseudonym` | allowed | allowed | no | 128 |
| `title` | no | allowed | no | 64 |
| `organizationName` | no | required | required | 64 |
| `organizationIdentifier` | no | required | required | 128 |

- `pseudonym` excludes `givenName` and `surname`, and needs [`professional_name`](#professional-names).
- Everything else is refused, including addresses, ID numbers and an email in the subject. The policy allows some of
  them, but a certificate is published in every signed file. This table is stricter on purpose.
- A title for an individual is refused for now: a regulated profession needs evidence rules of its own.
- A legal name (`commonName`, `givenName`, `surname`) comes from identity evidence or an authorization with `validates_person`. Neither can fill a `pseudonym`. For an
  organization, `commonName` equals `organizationName`.
- From a [document](#documents), only the given and family name can fill a field.
- `title` comes from an authorization. Supplementary evidence never fills a field.

A credential or claim that no field, `derived` entry or email uses is private. The wallet MUST show the two groups apart: what becomes public,
and what only the CA sees.

### Derived statements

An accreditation that was only checked says nothing to a verifier. To say it publicly, `derived` adds a policy OID when a credential was presented and verified:

```jsonc
"derived": [{ "policy": "2.25.1002", "credential": "press", "meaning": "Held a press card accepted by this CA at issuance", "url": "https://ca.example/policies/press" }]
```

The wallet MUST show the `meaning` as public. The OID itself can reveal something sensitive, so the credential SHOULD be in an optional set. The person then decides
by presenting it or not. A verifier may rely on the OID only if it knows this CA's definition.

### Values

1. A value is a JSON string. Refuse any other type, except where `values` compares numbers or booleans.
2. Normalize to Unicode NFC, trim it, and turn each run of white space into one space.
3. Refuse an empty result, control characters, and invisible or direction-changing characters.
4. Count Unicode code points against `max_length`, or the table's limit, which `max_length` can only lower. Refuse a longer value. Never shorten one.
5. Compare values exactly, including case. Never translate or transliterate.

Templates, scripts, regular expressions, extensions and any other computed value aren't part of this version.

## Digest and publication

- Publish the manifest as `application/json` at `id` over HTTPS, at most 256 KB, without redirects. Numbers are integers. Refuse duplicate names.
- `sha256` in an [offer reference](cawg-cert-enroll-1.0.md#offers) is the unpadded base64url SHA-256 of the
  [JCS](https://www.rfc-editor.org/rfc/rfc8785) form of the whole manifest. `id` and `version` are those of the manifest.
- A version never changes once published. `id` always serves the latest one. The CA keeps every version as long as
  the records of the enrollments under it.
- The CA lists its offers in its DID document. That list, and a manifest fetched from a URL, are only hints. The manifest binds the CA once a `challenge` whose
  `ca-proof` verifies repeats its digest. The `ca_did` of that challenge MUST [equal `ca`](cawg-cert-enroll-1.0.md#offers). The wallet still decides whether to trust the CA.
- Fetching one offer tells the CA that somebody is interested in it. A wallet SHOULD fetch all of a CA's offers together.

## Evaluation

Both sides follow the same steps and MUST reach the same result.

**Wallet, before the request**

1. Check the manifest: schema, [rules](#rules-the-schema-cant-check), window, and that `ca` is a CA the person accepts.
2. Find the credentials that match each query entry: format, type, accepted issuer, claims and `values`. Do this locally.
3. In each set take the first option it can fill, unless the person picks another. Offer optional sets as a choice. The wallet doesn't hold
   a [document](#documents), so it asks whether the person has one of the accepted kind. It doesn't know a professional name either. If a required set can't be filled, stop. Nothing is sent.
4. Run the CA's steps 2 to 5 itself, and show the outcome: public fields, private claims, end date, agreement and records. For a document
   it shows which values will be public and which stay private, without the values. For a professional name it says that the legal name stays private,
   and warns that an email, a DID or an organization in the certificate can still lead to it.

**CA, after the presentation**

1. Verify every proof, as the [presentation binding](cawg-cert-enroll-1.0.md#presentation-binding) and the [page check](cawg-cert-enroll-1.0.md#documents-on-the-cas-page) require.
2. Check that the credentials fill every required set and that each matches its query and evidence entry.
3. Check validity, status and age, and for identity evidence that the [presence](#presence) check passed. A CA does that
   one after the others, so that nobody shows their face for an enrollment that fails anyway. An authorization MUST have an expiry. Check the holder key, `links` and `match`.
4. If the offer has `professional_name`, [check the name](cawg-cert-enroll-1.0.md#professional-name), before the presence check. Then work out the fields and the derived OIDs.
5. Set the end: the earliest of `max_days` from `not_before` and the expiry of every credential presented, for a document its `expiry_date`.

`not_before` is the CA's choice, in the `preview`: at most one hour before the `created_time` of the `request`, and not after that of the `preview`. Both sides calculate from it. Before the
request the wallet doesn't know it, and shows the end as an estimate, calculated from the current time.

The wallet checks that `not_before` is in those limits, calculates the end again from it, and compares the `preview` with its own result: the same fields, policies and EKUs, plus only an email or DID it asked for, and an end no
later than its own. It MUST refuse a difference (`…preview-mismatch`), except for values from a `record`, a document or a professional name, and an end date
that a document brings forward. The person checks those. A professional name MUST still be the same in both fields, and meet the rules for [values](#values).

| Situation | Result |
|---|---|
| The wallet can't fill a required set | No request |
| The CA receives a set that doesn't fill the query, or a failed check in steps 1 to 4 | `…proofing-failed` |
| A status is unknown | `…status-unavailable` |

### Asking over DIDComm

The CA sends one Present Proof `request-presentation` with one attachment in RFC 0882's request format, `didcomm/dcql-request@v1.0`:

- `dcql_query` equals the [remaining query](#proofing-and-method) exactly. The wallet MUST refuse any difference, so the CA can't ask for more than it published.
- `nonce` is the nonce of the `challenge`.
- `audience` is `didcomm:` followed by `ca_did`. The wallet's check that this names the recipient is the `ca-proof` on the same thread, which ties `ca_did` to the
  connection. This replaces the bare `ca_did` that enrollment without an offer uses.

RFC 0882 is a proposal and is written for Present Proof 2.0. This profile uses its attachments in 3.0, which hasn't registered them.

## Rules the schema can't check

A manifest that breaks one of these is invalid. The wallet ignores the offer and the CA MUST NOT publish it.
The codes are those in [invalid.json](manifest-examples/invalid.json).

| Code | Rule |
|---|---|
| `host` | `id` is on the host of `ca` |
| `window` | `valid_from` is before `valid_until` |
| `evidence` | `evidence` has exactly the ids in the query. Ids are unique. If there are sets, they name every one of those ids and no other |
| `same-person` | In every selection each credential is [tied](#one-person) to the others |
| `unqueried` | Every path in `fields`, `professional_name`, `match`, `links`, `verified_at`, `portrait` and `authorizes` is a claim in that credential's query |
| `authorizes` | The `authorizes` claim has exactly one value in the query |
| `no-identity` | Every combination has identity evidence, or an authorization with `validates_person` |
| `no-authorization` | For `sponsor` with `credentials`, every combination has exactly one authorization |
| `issuer` | Every issuer has the members its `kind` needs |
| `age` | `verified_at` and `max_age_days` are there when required |
| `field` | Only the types the table allows, none twice, all required ones present, `pseudonym` without `givenName` or `surname` |
| `source` | Sources are of a kind that may fill that field, and from a document only the names |
| `unfilled` | A field that isn't `optional` has a source in every combination |
| `page` | `page` is there exactly when the query has identity evidence or, with `credentials`, there is a `professional_name`. It is on the host of `ca` |
| `document` | Every document has the claims and evidence members allowed for its format. No combination has two |
| `link` | Links go from a document to another credential. Every selection, optional sets included, with a document and another credential has one |
| `presence` | `presence` is there exactly when the query has identity evidence, and lists `agent`. Each identity credential names a `portrait`, no other evidence does, and no field uses it. A document's `portrait` claim has `intent_to_retain` set to `false` |
| `professional-name` | `professional_name` is there exactly when there is a `pseudonym` field. That field and `commonName` then have it as their only source and aren't `optional`, and nothing else has it. `enterprise-ra` is only for a `sponsor` with `credentials`, and is listed exactly when there are `claims`, each in the query of an authorization. If it is the only method, every combination has one of those credentials |
| `length` | `max_length` isn't above the table's limit |
| `eku` | `emailProtection` isn't listed |
| `derived` | Each names a credential in the query, and its OID isn't in `policies` |

## Limits of this draft

- **Not compliant by itself.** A valid manifest says what a CA intends. Whether its issuers and checks meet the policy is for its practice statement and
  audit. Credentials as identity evidence still depend on open policy pull requests, see the [plan](credential-enrollment-plan.md#policy-baseline).
- **Organizations** can only be described with `ca-check`. Credentials for a legal entity or its representative aren't covered.
- **The newsroom list is public.** An offer that accepts several organizations shows that they are customers of the CA. One offer per
  organization narrows that and doesn't remove it.
- **Names on documents.** The certificate gets the name as the document writes it, including all capitals. A document whose name is longer than 64 characters can't be used for
  `commonName`.
- **Checking a professional name takes judgement.** Two programs can agree on the fields but not on whether credits are genuine or a name imitates somebody. That is for the practice statement and
  audit. A confirmation can also take longer than the browser session, and the person then has to come back.
- **Faces.** Facial comparison is regulated, in some places strictly. A CA needs its own legal advice on consent, notice and deletion. The best checks can still be fooled.
- **Credentials with a photo are rare.** An identity credential without one is refused here. The policy change would also allow a photo from other accepted evidence about the same person, which this version can't describe.
- **Not everybody has a mobile licence.** An offer that accepts one SHOULD accept a government photo ID too.
- **A photo ID is weaker than a licence.** It has no signature to verify, so good forgeries and manipulated video are a real risk. A CA can give certificates that rest on one their own
  policy OID by publishing a separate offer.
- **Credential formats.** The planned [credential issuer service](../credential-issuer-service.md) signs W3C 2.0 credentials as `vc+jwt`. DCQL and RFC 0882 have no
  identifier for that, so those credentials can't be requested. For the pilot it would have to issue one of the three formats above.
- **One evaluator.** The examples are checked by one program. Agreement between a real CA and a real wallet is still to be shown.
