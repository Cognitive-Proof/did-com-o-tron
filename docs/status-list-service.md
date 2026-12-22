# Status list service: design

Status: **draft**, open questions researched December 2026

## Purpose of this document

Systems that issue W3C Verifiable Credentials or mDOCs (ISO 18013-5 / ISO 23220) mark each credential with a
**status entry**: a pointer to one slot in a published, signed **status list**. Changing that slot later revokes or
suspends the credential without contacting the holder.

This document designs a standalone microservice that handles status lists on behalf of many issuers (**tenants**).
An issuing system authenticates to the service, asks for a new status slot, and gets back the exact claim to put in
the credential. Later it asks the service to change the slot's status. The service publishes and signs the lists
that verifiers fetch.

The service covers two formats:

| Format | Used by | Spec |
|---|---|---|
| **Bitstring Status List** | W3C Verifiable Credentials | W3C Bitstring Status List v1.0 |
| **Token Status List** | mDOC, SD-JWT VC | IETF draft-ietf-oauth-status-list-22 (in the RFC Editor queue, December 2026), as profiled by ISO 18013-5 (2nd edition) |

The service does **not** sign credentials. It only signs status lists, with keys that can sign nothing else.

This is a standalone design. It does not replace the delegation status list the did-com-o-tron requester hosts
itself (`/status/delegations-1`, [CAWG Sign-off](protocols/cawg-signoff-1.0.md)). The single-issuer service in
[credential-issuer-service.md](credential-issuer-service.md) is the smaller alternative for one issuer with one key.

## Terms

**Tenant.** An issuer that uses the service. Each tenant has its own keys, lists and credentials for the API.

**Status list.** A bitstring (W3C) or packed array of 1, 2, 4 or 8-bit values (Token Status List), compressed and
signed, published at a URL. Each credential owns one index in it.

**Allocation.** One reserved index in one status list, owned by one tenant. Identified by an opaque
`allocation_id`, which is the only handle the issuer keeps.

**Status-only key.** A per-tenant signing key held by the service that the tenant has bound to its identity for
signing status lists. It cannot be used to sign credentials.

**Signer.** The one component of the service that may use the status-only keys. It enforces the rules in
[section 8](#8-publishing-and-signing) before it signs.

## 1. Design decisions

1. **One service, two formats.** Both formats are "a signed list of small values at a URL". Allocation, status
   updates, publishing and key handling are the same; only the encoding and the signature envelope differ.
2. **Delegated, status-only signing keys (model C).** The service generates a key per tenant per format in a KMS or
   HSM. The key is non-exportable and sign-only. The tenant binds it to its own identity: a verification method in
   its DID document (W3C) or a certificate from its IACA (mDOC). Verifiers then trust the list through the same trust
   anchor they already use for the tenant's credentials.
3. **The service never holds credential-signing keys.** If the service is compromised, the worst outcome is wrong
   statuses, never forged credentials.
4. **Revocation is one-way, and the Signer enforces it.** Even a fully compromised API layer cannot bring a revoked
   credential back. See [section 8](#8-publishing-and-signing).
5. **No credential or holder data.** The service knows indexes and statuses, nothing about who or what they belong
   to.
6. **Hosted on Cloudflare Workers with one Durable Object per status list.** The Durable Object is the single owner of
   a list's counter and bitstring, so allocation needs no locking, and its alarm drives publishing. Signing keys live
   in an external HSM-backed KMS (AWS KMS or GCP Cloud KMS), because Cloudflare has no non-exportable signing key.
   See [section 2](#2-components).
7. **The status list is secured the same way as the tenant's credentials.** Bitstring Status List asks for this
   (section 3.6). VC-JOSE (`application/vc+jwt`) is built first, Data Integrity `ecdsa-rdfc-2019` second. mDOC uses a
   CWT; SD-JWT VC uses a JWT.
8. **mDOC lists are 1 bit per entry** (valid or revoked), as ISO 18013-5 expects. Suspension is available to W3C and
   SD-JWT VC tenants only. See [section 7](#7-status-model).

### Alternatives considered

| Model | Why not the default |
|---|---|
| **Service holds the issuer's credential keys** | Turns a status service into a credential forgery target. Gives nothing that model C does not. Rejected. |
| **Issuer signs every list** (service builds the bitstring, issuer signs it) | The issuer signs bits it cannot check unless it keeps its own copy of every status. The issuer has to be online for every refresh, for the life of every credential, or lists expire. Revocations wait on the issuer. Kept as an option ("bring your own signer", [section 12](#12-bring-your-own-signer)) for issuers that cannot delegate a key. |

## 2. Components

The service runs on Cloudflare Workers. Logically it has four parts: an **API**, a **Publisher**, a **Signer**, and
**public serving**. Each maps onto Cloudflare primitives as follows.

```
                ┌──────────────────────────────── Cloudflare ────────────────────────────────┐
[Issuer] ──────▶│ API Worker ──▶ D1 (tenants, keys, list directory, audit log)               │
                │     │                                                                      │
                │     ├──▶ TenantDO (one per tenant: active list per format, rollover)       │
                │     │                                                                      │
                │     └──▶ ListDO (one per status list, SQLite storage)                      │
                │            - cursor, perm_seed, allocations, current bitstring             │
                │            - alarm: batched publish, refresh at ttl/2   ← the Publisher    │
                │            │  proposed list + version (service binding)                    │
                │            ▼                                                               │
                │         Signer Worker ──▶ SignerDO (one per status list)                   │
                │            │                - last-signed copy and version                 │
                │            │                - enforces the section 8.2 rules               │
                │            │                                                               │
                │            ├──▶ AWS KMS / GCP Cloud KMS (P-256 Sign, HSM-backed) ──────────┼──▶ external
                │            ▼                                                               │
                │         R2 (signed lists) ──▶ Public Worker + CDN cache ───────────────────┼──▶ [Verifiers]
                └────────────────────────────────────────────────────────────────────────────┘
```

| Component | Cloudflare primitive | Does | Has access to |
|---|---|---|---|
| **API** | API Worker | Authenticates tenants, routes allocations and updates, onboards keys | D1, TenantDO, ListDO |
| **Tenant coordinator** | **TenantDO**, one per tenant | Hands out the active list per format and purpose; opens the next list at 80% full | D1, ListDO |
| **List owner and Publisher** | **ListDO**, one per status list, SQLite-backed | Allocates indexes, records statuses, holds the bitstring; its alarm builds and sends the next version | Its own storage, Signer (service binding) |
| **Signer** | **Signer Worker** + **SignerDO**, one SignerDO per list | Checks the proposed list against its own last-signed copy, signs, writes to R2 | KMS (sign only), SignerDO, R2 |
| **Public serving** | **R2** + Public Worker + CDN cache | Serves signed lists and the aggregation document | R2 (read only) |
| **Signing keys** | AWS KMS (`ECC_NIST_P256`) or GCP Cloud KMS (`EC_SIGN_P256_SHA256`, HSM) | Non-exportable P-256 keys, one per tenant per format | — |

Why this split:

- **A Durable Object per list** is single-threaded, so the cursor and bitstring stay consistent with no locks. A list
  is 16 KB to 1 MB of state, which fits comfortably in Durable Object storage.
- **Alarms** replace a separate publisher process. Each ListDO keeps one alarm set to the earlier of "next batched
  publish" and "refresh at `ttl/2`".
- **The Signer is separate from the ListDO.** Its last-signed copy lives in SignerDO storage, which the API and
  ListDO cannot write. Only the Signer Worker holds the KMS credentials, and it is reachable only through a service
  binding, with no public route.
- **The KMS credentials allow only `Sign`** on keys tagged `purpose=status-list`. Leaking them gives sign access that
  can be revoked, never the key itself.
- **The public path only reads R2**, so verifiers can still fetch lists when the API, D1, the Durable Objects or the
  KMS are down.

**Routing.** `allocation_id` encodes the list (`alc_<list_id>_<random>`), so an update goes straight to the right
ListDO without a lookup.

**Development mode.** Instead of an external KMS, the Signer Worker can import a P-256 key from a Worker secret as a
non-extractable Web Crypto key. The key then lives in Cloudflare's secret store, not an HSM: use this for development
and low-assurance tenants only.

## 3. Keys

- **Algorithm: P-256 / ES256 for both formats.** AWS KMS and GCP Cloud KMS both support it for non-exportable
  signing, ISO 18013-5 allows it, and both W3C securing mechanisms accept it (Data Integrity `ecdsa-rdfc-2019`, or
  VC-JOSE with `ES256`). One algorithm means one KMS code path.
- **Where keys live:** AWS KMS or GCP Cloud KMS (HSM protection level), called from the Signer Worker over HTTPS.
  Development mode uses a Worker secret ([section 2](#2-components)).
- **One key per tenant per format.** Tagged `purpose=status-list` and `tenant=<id>` in the KMS. The Signer's KMS role
  may only call `Sign` on keys with that tag.
- **Key states:** `pending` (created, not yet bound) → `active` (bound and verified) → `retired` (no longer used to
  sign).

## 4. Tenant onboarding

### 4.1 W3C: binding through the DID document

1. `POST /admin/tenants/{t}/keys {"format": "w3c"}`. The service creates the KMS key and returns the public key (as
   `publicKeyMultibase` and as JWK) and a suggested verification method ID, for example
   `did:web:issuer.example#status-1`.
2. The issuer adds the key to its DID document as a verification method, referenced from `assertionMethod`.
3. `POST /admin/tenants/{t}/keys/{k}/activate`. The service resolves the DID, checks that the verification method is
   present, listed under `assertionMethod`, and has the same public key, then signs and verifies a test list. Only
   then does the key become `active`.
4. **Ongoing:** the service resolves the DID periodically (default every hour). If the verification method has gone,
   the issuer has withdrawn the delegation. The service stops signing for that tenant and alerts.

The status list credential then has the same `issuer` as the tenant's credentials. Verifiers need no new trust
logic. Bitstring Status List allows this and more: the list's issuer MAY even differ from the credential's issuer,
and the spec places no restriction on which key or verification method secures the list (see
[section 13.1](#131-do-w3c-verifiers-accept-a-list-signed-by-a-different-verification-method-of-the-same-did)).

This needs a DID method whose document the issuer can update (`did:web`, `did:webvh` and similar). It does not work
with `did:key`.

### 4.2 mDOC / Token Status List: binding through a certificate

1. `POST /admin/tenants/{t}/keys {"format": "tsl", "subject": {...}}`. The service creates the KMS key and returns a
   CSR for it.
2. The issuer's IACA (the same IACA that signs its Document Signer certificates) issues a status list signer
   certificate for the CSR. It should carry the `id-kp-oauthStatusSigning` extended key usage once that OID is
   assigned; until then, leave it out or use a private EKU (see
   [section 13.2](#132-certificate-profile-for-the-mdoc-status-list-signer)).
3. `POST /admin/tenants/{t}/keys/{k}/certificate` with the chain. The service checks that the chain reaches the IACA
   root the tenant declared, that the certificate's public key is the KMS key, that it is within its validity
   period, and that its key usage allows `digitalSignature`.
4. `POST /admin/tenants/{t}/keys/{k}/activate`. Test sign and verify, then `active`.
5. **Ongoing:** the service watches certificate expiry and warns 30 days ahead. It can also check the IACA's CRL.

For a tenant that issues SD-JWT VC with Token Status List, the same flow applies, with the certificate (or a
JWK published by the tenant) chaining to whatever the tenant's verifiers trust.

## 5. Data model

Data is split by owner. Cross-list data lives in D1; each list's own data lives inside its Durable Objects.

**D1 (shared):**

```
tenant       (id, name, auth_client_id, formats[], publish_interval, list_ttl,
              w3c_securing: "vc-jose" | "di-ecdsa-rdfc-2019", w3c_purposes[], tsl_bits: 1 | 2)
signing_key  (id, tenant_id, format, kms_ref, vm_id | x5chain,
              state: pending | active | retired, activated_at, retired_at)
status_list  (id, tenant_id, format, purpose | bits, size, url,
              state: active | full | retired, last_signed_at)          -- directory only
audit_log    (ts, tenant_id, actor, allocation_id, old_status, new_status, request_id)
```

**ListDO storage (SQLite, one database per list):**

```
list_state   (perm_seed, cursor, size, bits, version, dirty, bitstring BLOB)
allocation   (id, idx, group_id, status: valid | suspended | revoked,
              idempotency_key, created_at, updated_at)
```

**SignerDO storage (one per list):**

```
last_signed  (list_id, format, purpose | bits, size, version, bitstring BLOB, signed_at, key_id)
```

`perm_seed` is secret and never leaves the ListDO.

For W3C with suspension enabled, one logical allocation owns two slots, one in a revocation list and one in a
suspension list. The two slots share a `group_id`. They live in different ListDOs, so no write covers both, and the
API orders the writes so that a failure part-way never leaves the credential wrongly valid:

- **Allocating.** The API allocates the revocation slot first, then the suspension slot, and returns the allocation
  only when both succeed. If the second fails, the first slot is left as an orphan: it is never handed out again
  and stays `valid`, which costs one index and nothing else. A retry with the same `Idempotency-Key` reuses the
  orphan rather than allocating a new one.
- **Suspending or reinstating** (`valid ⇄ suspended`) touches only the suspension slot.
- **Revoking a valid credential** touches only the revocation slot.
- **Revoking a suspended credential** sets the revocation slot first, then clears the suspension slot. If the
  second write fails, the credential shows as both revoked and suspended, which verifiers treat as revoked. The API
  retries the second write.

## 6. Allocating indexes

- **Random order without a free-slot table.** Each list has a secret `perm_seed`. The n-th allocation in a list gets
  `idx = PRP(perm_seed, cursor++)`, where `PRP` is a keyed pseudorandom permutation over `[0, size)` (for example a
  small Feistel network with cycle-walking). This gives no collisions, O(1) allocation, and indexes that say nothing
  about issuance order or time.
- **List size: at least 131,072 entries.** This is the W3C herd privacy minimum (16 KB uncompressed). Use the same
  minimum for Token Status List.
- **Rollover.** The TenantDO opens the tenant's next list (new ListDO, new D1 directory row) when the current one
  reports 80% full. A list whose cursor reaches `size` becomes `full` and accepts no new allocations. Its entries stay
  live.
- **Atomic.** The ListDO is the only writer of its cursor and handles one request at a time, so two requests can never
  get the same index.
- **Idempotent.** A request with an `Idempotency-Key` the tenant has already used returns the original allocation.
- **Batches.** `count: N` returns N allocations. For mDOC batch issuance, where the copies must not be linkable, they
  may be spread over several lists.
- **Never reused.** An index stays owned by its allocation after the credential expires.

## 7. Status model

One internal model for both formats:

```
valid ⇄ suspended
valid → revoked
suspended → revoked        (revoked is final)
```

Any other transition returns `409 Conflict`.

| Internal | Token Status List (`bits` = 2) | W3C |
|---|---|---|
| `valid` | `0x00` | revocation bit 0, suspension bit 0 |
| `suspended` | `0x02` | suspension bit 1 |
| `revoked` | `0x01` | revocation bit 1 |

**mDOC tenants use `bits` = 1, so only `valid` and `revoked`.** Implementers read ISO 18013-5 (2nd edition) as
requiring `bits` = 1 for mdocs, and as not allowing suspension for the mDL doctype (see
[section 13.2](#132-certificate-profile-for-the-mdoc-status-list-signer)). The API returns `409` for `suspended` on a
1-bit list. SD-JWT VC tenants on Token Status List may use `bits` = 2 to get suspension.

## 8. Publishing and signing

### 8.1 Publisher (the ListDO alarm)

- A status change sets `dirty` in the ListDO and, if no alarm is due sooner, sets the alarm for `publish_interval`
  from now (per tenant, default 30 seconds).
- When the alarm fires, the ListDO increments `version` and sends the bitstring, version and list parameters to the
  Signer over the service binding.
- After a successful sign, the ListDO sets the next alarm for `ttl / 2`, so a list is re-signed even when nothing
  changes and a published list never expires.
- If signing fails, the alarm retries with backoff. The previous signed list stays published until its `exp`.

### 8.2 Signer rules

The Signer keeps its own copy of the last list it signed in the list's SignerDO, and compares against that, never
against what the ListDO says the old list was. It **refuses to sign** if:

1. any index that is revoked in its last-signed copy is not revoked in the proposed list (W3C revocation list: bit
   1 → 0; Token Status List: value `0x01` → anything else);
2. the list ID, size, format, purpose or `bits` differ from the last-signed copy;
3. the version is not greater than the last-signed version;
4. the tenant's key is not `active`.

A refusal is logged and alerts. The list stays at its last good version.

### 8.3 What gets signed

**W3C.** A `BitstringStatusListCredential`:

- `id`: the list URL
- `issuer`: the tenant's DID
- `validFrom`, `validUntil` (`validUntil` = `validFrom` + `list_ttl`)
- `credentialSubject`: `{ "type": "BitstringStatusList", "statusPurpose": ..., "encodedList": ... }`, with
  `encodedList` GZIP-compressed and multibase base64url-encoded
- secured with Data Integrity (`ecdsa-rdfc-2019`) or VC-JOSE (`application/vc+jwt`, `ES256`), per tenant, to match
  what that tenant's verifiers accept; the proof's verification method is the delegated key from
  [section 4.1](#41-w3c-binding-through-the-did-document)

For W3C lists, also set the optional `credentialSubject.ttl` (in milliseconds) and keep `Cache-Control` in line with
it, as the spec recommends.

**Token Status List.** A status list token:

- CWT (`application/statuslist+cwt`) for mDOC tenants, with `x5chain` in the header (ISO requires the CWT form for
  mdocs); or JWT (`typ: statuslist+jwt`) for SD-JWT VC tenants
- claims: `sub` = the list URL, `iat`, `exp`, `ttl`, and `status_list { bits, lst }` with `lst` ZLIB/DEFLATE
  compressed; `exp` is always set for mDOC tenants, and should not outlast the signer certificate
- optionally `aggregation_uri` in `status_list`, pointing at the tenant's aggregation endpoint
  ([section 13.4](#134-aggregation-endpoint))

Verifiers give the token's `exp` and `ttl` priority over HTTP caching headers, so those claims, not
`Cache-Control`, are what actually set the refresh rate.

### 8.4 Serving

The Signer first records the new version as its last-signed copy in the SignerDO, and only then writes the signed
list to R2. If the R2 write fails, the previous list stays published and the next signing replaces it. The reverse
order would be unsafe: if the SignerDO update failed after the R2 write, R2 would hold a version the Signer does not
remember, and the next proposal would be checked against an older copy, which could un-revoke something the
published list already revoked.

The Public Worker serves R2 objects through the Cache API. `GET` returns the latest version with
`Cache-Control: max-age` no longer than the list's `ttl`. W3C lists are served with `Content-Type:
application/vc+jwt` (or `application/vc` for Data Integrity tenants). The Token Status List endpoint returns CWT
(`application/statuslist+cwt`) or JWT (`application/statuslist+jwt`) depending on `Accept`. Caching at the CDN also means verifiers' fetches reach the service less often, which leaks less
about when credentials are presented.

## 9. Key rotation and compromise

**Rotation is cheap.** Nothing signed with a status key lives longer than one `list_ttl`. To rotate:

1. Onboard and activate a new key ([section 4](#4-tenant-onboarding)).
2. The Publisher re-signs every list for the tenant with the new key on the next cycle.
3. Retire the old key after one maximum `list_ttl`. The issuer can then remove the old verification method or let
   the old certificate lapse.

**If a status key is compromised:**

1. The issuer removes the verification method from its DID document, or revokes the signer certificate.
2. The service activates a new key.
3. Before re-signing, the service checks the statuses in the ListDOs against the audit log, since an attacker may
   also have changed stored statuses.
4. Every list is re-signed with the new key.

Because of the Signer rules, the damage from a compromise of the API, D1 or the ListDOs is limited to wrongful
revocations or suspensions, which can be corrected. A revoked credential cannot be made valid again. A compromise
of the KMS key itself lets the attacker sign arbitrary lists until the issuer withdraws the binding in step 1, which
is why withdrawal must be fast and the DID or certificate check in [section 4](#4-tenant-onboarding) runs
continuously.

## 10. API

### Issuer API

Authenticated with OAuth 2.0 client credentials, one client per tenant. Scopes: `status:allocate`, `status:update`,
`status:read`.

```
POST  /v1/allocations          {format, purposes | bits, count}     → allocations with claim fragments
PATCH /v1/allocations/{id}     {status}                             → 200 | 409 invalid transition
GET   /v1/allocations/{id}                                          → current status
```

Request:

```json
{ "format": "w3c-bsl", "purposes": ["revocation", "suspension"], "count": 1 }
```

W3C response. `credentialStatus` goes into the credential as is:

```json
{
  "allocations": [{
    "allocationId": "alc_01J...",
    "credentialStatus": [
      {
        "id": "https://status.example/w3c/t1/7#48213",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "48213",
        "statusListCredential": "https://status.example/w3c/t1/7"
      },
      {
        "id": "https://status.example/w3c/t1/8#90377",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "suspension",
        "statusListIndex": "90377",
        "statusListCredential": "https://status.example/w3c/t1/8"
      }
    ]
  }]
}
```

Token Status List request and response. `status` goes into the credential (the mDOC MSO, or the SD-JWT VC) as is.
The request below is for an mDOC tenant, so `bits` is 1; an SD-JWT VC tenant may ask for 2:

```json
{ "format": "token-status-list", "bits": 1, "count": 1 }
```

```json
{
  "allocations": [{
    "allocationId": "alc_01J...",
    "status": { "status_list": { "idx": 48213, "uri": "https://status.example/tsl/t1/7" } }
  }]
}
```

Update:

```json
PATCH /v1/allocations/alc_01J...
{ "status": "revoked" }
```

### Admin API

Scope `admin`.

```
POST  /admin/tenants
POST  /admin/tenants/{t}/keys                    {format, subject?}  → public key / CSR
POST  /admin/tenants/{t}/keys/{k}/certificate    {x5chain}
POST  /admin/tenants/{t}/keys/{k}/activate
POST  /admin/tenants/{t}/keys/{k}/retire
```

### Public

No authentication.

```
GET   /w3c/{tenant}/{list}     → signed BitstringStatusListCredential (application/vc+jwt | application/vc)
GET   /tsl/{tenant}/{list}     → signed status list token (Accept: application/statuslist+cwt | +jwt)
GET   /tsl/{tenant}/aggregation → {"status_lists": [ ... ]}  (application/json)
```

The public endpoints must never require authentication. The EUDI ARF forbids a provider from requiring relying
parties to authenticate before downloading a status list.

## 11. Operations

- **Audit log** of every allocation, status change, key event and Signer refusal, append-only, in D1 and shipped
  off Cloudflare with Logpush so a Cloudflare-side compromise cannot rewrite it.
- **Alerts:** Signer refusal; DID verification method missing; certificate expiring or revoked; a list not
  re-signed within `ttl / 2`; a tenant revoking an unusual number of credentials in a short time.
- **Scheduled checks:** a Cron Trigger on the API Worker re-resolves tenant DIDs (hourly), checks certificate expiry
  (daily), and finds lists whose `last_signed_at` in D1 is older than `ttl / 2`.
- **Availability:** the Public Worker only reads R2, so lists stay available when the API, D1, the Durable Objects or
  the KMS are down. Lists stay valid for one `ttl` without the Signer. Size `list_ttl` against how long a KMS or
  Signer outage you need to ride out.
- **Isolation:** the Public Worker, API Worker and Signer Worker are separate Workers with separate bindings. Only the
  Signer Worker has the KMS credentials and write access to R2; it has no public route and is reached only from
  ListDOs over a service binding.

## 12. Bring your own signer

For a tenant that cannot delegate a key, the Signer can run on the tenant's side instead. The contract is the same:
the Publisher sends the proposed list and version, the tenant's Signer applies the rules in
[section 8.2](#82-signer-rules) against its own last-signed copy, signs, and returns the signed list for publishing.

The tenant has to keep its Signer available. If it does not re-sign before `ttl`, its lists expire and verifiers will
treat its credentials as having unknown status.

## 13. Research findings (December 2026)

These were open questions in the first draft. Sources are listed at the end of each answer. Statements marked
*implementer reading* come from vendor documentation or issue trackers, not from the standard's own text. Check them
against the published ISO 18013-5 second edition before relying on them.

### 13.1 Do W3C verifiers accept a list signed by a different verification method of the same DID?

**Yes, as far as the spec is concerned.** Bitstring Status List v1.0 (W3C Recommendation, 15 May 2025):

- The validation algorithm (section 3.2) has no issuer-matching step. It only requires that the list's proofs verify
  (step 4) and that the status purpose matches (step 5).
- Section 2.2 explicitly allows the issuers to differ: the credential's issuer "MAY be different" from the status list
  credential's issuer. A non-normative note says verifiers are expected to trust both issuers.
- Nothing restricts which key or verification method secures the list.

So a list with `issuer` set to the tenant's DID, signed by a dedicated verification method of that DID, meets the spec.
Individual verifier libraries may still apply their own policy (for example, requiring the same issuer). That is
unlikely to reject our design, since the issuer is the same DID, but test against the verifiers each tenant targets.

Source: [Bitstring Status List v1.0](https://www.w3.org/TR/vc-bitstring-status-list/).

### 13.2 Certificate profile for the mDOC status list signer

**Token Status List (draft-22).** The Status Issuer "can be either the Issuer or an entity that has been authorized
by the Issuer" (section 1). The draft does not mandate key resolution or trust management (section 11.3), but
recommends for a separate signer that:

- its certificate carries the extended key usage `id-kp-oauthStatusSigning` (section 10);
- it is issued by the same CA as the credential issuer's certificate.

The EKU OID is still `1.3.6.1.5.5.7.3.TBD` in draft-22. IANA has approved the registration, so the number will be
assigned when the RFC is published. Some tools already list `1.3.6.1.5.5.7.3.45`; treat that as unconfirmed until
the RFC is out. MATTR uses a private EKU in the meantime.

**ISO 18013-5 (2nd edition), implementer reading:**

- The status list is signed by a dedicated status list signer certificate that chains to the same IACA that signed
  the Document Signer certificates for the credentials on the list (clause 12.3.6.2).
- The Document Signer itself may also sign the list. The EKU is described as something that "may be used", so it is
  not mandatory (clause 12.3.6.3).
- The status list is a CWT, carries `x5chain`, and always has `exp`.
- `bits` = 1 is required for mdocs (clause 12.3.6.5), and suspension is not allowed for the mDL doctype
  (clause 12.3.6.1).
- Algorithms: ES256, ES384, ES512 or EdDSA. Our choice of ES256 is fine.
- The IACA root is not in the MSO `x5chain`, so verifiers must take it from their own trust configuration. At least
  one verifier (walt.id, issue #2481) did not handle that case yet.

**EUDI ARF.** No signer certificate profile was found in the ARF. It requires that status lists use random indexes,
cover enough attestations for herd privacy, and can be downloaded without relying-party authentication. Status list
authenticity is checked through the provider's trust anchor in the Trusted List. National profiles (for example
Italy's) put status list signing keys under the same CA as the PID signing keys.

**Effect on this design:** the onboarding in [section 4.2](#42-mdoc--token-status-list-binding-through-a-certificate)
stands. The service issues a CSR, the tenant's IACA signs it, and the EKU is added once the OID is assigned.
mDOC lists use `bits` = 1 ([section 7](#7-status-model)).

Sources: [draft-ietf-oauth-status-list](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/),
[MATTR Token Status List feature support](https://learn.mattr.global/docs/issuance/token-status-list-feature-support),
[walt.id issue #2481](https://github.com/walt-id/waltid-identity/issues/2481),
[isomdl PR #146](https://github.com/spruceid/isomdl/pull/146),
[EUDI ARF privacy risks and mitigations](https://eudi.dev/latest/discussion-topics/a-privacy-risks-and-mitigations/),
[Italian EUDI wallet trust infrastructure](https://italia.github.io/eid-wallet-it-docs/releases/1.3.2/en/trust-infrastructure.html).

### 13.3 Which W3C securing mechanisms to support

Bitstring Status List section 3.6 says implementers SHOULD use the same securing mechanism, with the same
cryptographic parameters and media type, for the status list as for the credentials. The spec's examples cover Data
Integrity (`ecdsa-rdfc-2019`, `eddsa-rdfc-2022`), JOSE (`application/vc+jwt`), COSE (`application/vc+cose`) and
SD-JWT.

**Decision:** the securing mechanism is a per-tenant setting that matches how the tenant secures its credentials.
Build **VC-JOSE (`application/vc+jwt`, ES256)** first. It signs a plain JWS, maps directly onto a KMS `Sign` call, and
needs no RDF canonicalization. Add Data Integrity `ecdsa-rdfc-2019` when the first tenant that uses it arrives; it
needs JSON-LD canonicalization and contexts in the Signer.

Source: [Bitstring Status List v1.0](https://www.w3.org/TR/vc-bitstring-status-list/), section 3.6.

### 13.4 Aggregation endpoint

Token Status List section 9 defines Status List Aggregation as optional. It is a JSON document
`{"status_lists": ["<uri>", ...]}` served as `application/json`, found through the `aggregation_uri` member of a
status list or the `status_list_aggregation_endpoint` issuer metadata parameter.

**Decision: offer it for Token Status List tenants.** It costs one endpoint per tenant, built from the list table.
It lets relying parties prefetch every list in the background instead of fetching at presentation time, which the
EUDI ARF asks of them and which leaks less about when credentials are used. Bitstring Status List has no equivalent,
so W3C tenants don't get one.

Source: [draft-ietf-oauth-status-list](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/), section 9.

### 13.5 Hosting

**Decision: Cloudflare Workers, with one Durable Object per status list, and an external KMS for signing.** The design
needs a single atomic owner per list, scheduled work per list, cheap public serving and non-exportable P-256 signing.
Durable Objects (with alarms), R2 and the CDN cover the first three. Cloudflare has no HSM-backed, non-exportable
signing key, so the Signer calls AWS KMS or GCP Cloud KMS. The architecture is in [section 2](#2-components).

Sources: [Cloudflare Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/),
[AWS KMS Sign API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html),
[Google Cloud KMS](https://docs.cloud.google.com/kms/docs/reference/cng-signtool).

### 13.6 Still open

1. Confirm the ISO 18013-5 clause readings in 13.2 against the published second edition.
2. Use the numeric `id-kp-oauthStatusSigning` OID once the Token Status List RFC is published.
3. Pick AWS KMS or GCP Cloud KMS.
4. Test the W3C lists against the verifiers the first tenants use, including Credo, whose status list support was
   not checked here.

## 14. Build plan

Each phase ends with something that runs end to end.

| Phase | Builds | Done when |
|---|---|---|
| **1. Token Status List for mDOC, dev keys** | API Worker (allocate, update), TenantDO, ListDO with the PRP allocator and alarm, Signer Worker + SignerDO with the section 8.2 rules, R2 + Public Worker; CWT status list, `bits` = 1; signing with a Worker-secret key | An issuer allocates an index, revokes it, and a verifier fetches a signed CWT showing the change within `publish_interval` |
| **2. External KMS and mDOC onboarding** | AWS or GCP KMS signing; CSR generation, chain upload and checks, activation ([section 4.2](#42-mdoc--token-status-list-binding-through-a-certificate)); certificate expiry checks | A list signed by a KMS key with an IACA-issued signer certificate verifies in at least one mdoc verifier (for example isomdl or walt.id) |
| **3. W3C with VC-JOSE** | `BitstringStatusListCredential` as `application/vc+jwt`; revocation and suspension lists with `group_id`; DID-based onboarding and hourly DID checks ([section 4.1](#41-w3c-binding-through-the-did-document)) | A list signed with a delegated verification method of a `did:web` verifies in the verifiers the first W3C tenant uses |
| **4. SD-JWT VC and aggregation** | Status list JWT, `bits` = 2 with suspension; aggregation endpoint and `aggregation_uri` | An SD-JWT VC tenant can suspend and reinstate; the aggregation document lists all of a tenant's lists |
| **5. Hardening** | Key rotation, compromise runbook, Logpush audit trail, alerts, load test of allocation per ListDO | Rotation re-signs every list with no gap in availability; a simulated API compromise cannot un-revoke |
| **6. Data Integrity** (when a tenant needs it) | `ecdsa-rdfc-2019` securing in the Signer | Lists verify in that tenant's Data Integrity verifier |
