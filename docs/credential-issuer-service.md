# Credential issuer service: design

Status: **draft**, December 2026. Hosting: **Google Cloud Run**.

## Purpose of this document

A single microservice that issues W3C Verifiable Credentials for **one issuer, with one signing key, used by one
user**. The user signs in, uploads an unsigned credential and picks whether it gets a status list entry. The service:

1. adds a status entry to the credential, if asked;
2. signs the credential;
3. keeps the status lists, signs them with the **same key**, and uploads them to a Cloud Storage bucket that
   verifiers read.

Later the user can revoke or suspend a credential, and the service republishes the list.

| Format | Spec |
|---|---|
| Credentials | W3C Verifiable Credentials Data Model 2.0, secured with VC-JOSE (`application/vc+jwt`) |
| Status lists | W3C Bitstring Status List v1.0 |

mDOC and SD-JWT VC (Token Status List) are out of scope: they need a Document Signer certificate rather than a DID key.

This is a standalone design, separate from the did-com-o-tron requester. The requester keeps hosting its own
delegation status list (`/status/delegations-1`, [CAWG Sign-off](protocols/cawg-signoff-1.0.md)); this service does
not replace it. For a multi-issuer status service, see [status-list-service.md](status-list-service.md).

## Terms

**Issuance.** One credential the service signed.

**Status list.** A bitstring, GZIP-compressed and signed as a `BitstringStatusListCredential`, published at a URL.
Each credential with status owns one index in it.

**Index map.** A list's shuffled table of indexes. Entry *n* is the index the *n*-th credential on the list gets.

## 1. Design decisions

1. **One service, one key.** The same key signs credentials and status lists. Both are W3C credentials from the same
   issuer DID, signed by the same verification method, which Bitstring Status List allows
   ([section 13](#13-notes-on-the-specs)).
2. **The key is local or in Cloud KMS.** `local`: a P-256 private key in Secret Manager, imported as
   non-extractable; for development and low-assurance use. `kms`: a non-exportable P-256 key in Cloud KMS at HSM
   protection level, used only through `asymmetricSign`.
3. **One user, signed in by Identity-Aware Proxy.** IAP allows exactly one Google account. No passwords, no user
   table. A second issuer or user means deploying a second copy.
4. **The status list is optional per credential.** The user picks `none`, `revocation`, or
   `revocation+suspension` on each upload.
5. **Indexes come from a shuffled index map**, one per list ([section 6](#6-allocating-indexes)).
6. **Lists are published to a Cloud Storage bucket**, served through a load balancer on a domain the issuer controls,
   so verifiers can fetch lists even when the service is down.
7. **Revocation is one-way.** Before publishing, the service compares the new list with the one in the bucket and
   refuses to un-revoke anything ([section 8.2](#82-publish-check)).
8. **Reject conflicting fields; only fill in missing ones.** An upload that already has a `proof`, a
   `credentialStatus`, or a different `issuer` is rejected with a message. The service fills in `issuer`, `id` and
   `validFrom` only when they are absent ([section 7](#7-issuing-a-credential)), and never changes a value the user
   gave.

**What sharing one key and one service costs.** Anyone who gets the key, or control of the running service, can both
forge credentials and rewrite status lists. The publish check in decision 7 protects against bugs and bad database
writes, not against a compromised service. Keep the key in Cloud KMS for production and keep the service account's
permissions narrow ([section 11](#11-operations)).

## 2. Components

```
                ┌─────────────────────────── Google Cloud project ───────────────────────────┐
[User] ──HTTPS──▶│ HTTPS LB + IAP (one Google account, plus the Scheduler's service account)  │
                │        │                                                                   │
[Cloud Scheduler]──────▶│        ▼                                                                   │
                │   issuer (Cloud Run) ──▶ Cloud SQL for PostgreSQL                          │
                │        │                  issuances, lists, index maps, entries, audit log │
                │        ├──▶ Cloud KMS (or Secret Manager key)                              │
                │        ▼                                                                   │
                │   Cloud Storage bucket (signed lists) ──▶ HTTPS LB + Cloud CDN ────────────┼──▶ [Verifiers]
                └────────────────────────────────────────────────────────────────────────────┘
```

| Piece | Runs on | Does |
|---|---|---|
| **issuer** | One Cloud Run service | Web UI and API, upload checks, signing, index allocation, status changes, publishing |
| **Database** | Cloud SQL for PostgreSQL | Issuances, status lists, index maps, entries, audit log |
| **Key** | Cloud KMS (`EC_SIGN_P256_SHA256`, HSM) or Secret Manager | Signs credentials and status lists |
| **Public bucket** | Cloud Storage, public read, behind an HTTPS load balancer with Cloud CDN | Serves the signed lists |
| **Refresh job** | Cloud Scheduler, hourly | Re-signs lists before they expire |

The service's account may use Cloud SQL, call `asymmetricSign` on the one key (or read the one secret), and write
objects in the one bucket. Nothing else.

Cloud Run may run several instances at once. Allocation and publishing stay consistent because they use PostgreSQL
row locks, not anything held in memory.

## 3. Signing in

- An external HTTPS load balancer fronts the service, with IAP on. Only the configured Google account and the
  Scheduler's service account have `IAP-secured Web App User`. Cloud Run ingress is "internal and Cloud Load
  Balancing", so IAP cannot be bypassed.
- The service checks the IAP JWT (`x-goog-iap-jwt-assertion`) on every request. User routes require
  `ALLOWED_USER`; `/internal/refresh` requires the Scheduler's account.
- The user's email goes into the audit log for every sign and status change.

## 4. The key

1. Create the key. `issuer --print-public-key` prints it as JWK and as `publicKeyMultibase`.
2. The issuer adds it to its DID document as a verification method under `assertionMethod`, for example
   `did:web:issuer.example#key-1`. This one verification method secures both credentials and status lists.
3. On startup and every hour, the service resolves the DID and checks that the verification method is present and
   has the same public key. Until that passes, it refuses to sign anything. If the verification method disappears
   later, it stops signing and alerts.

**Cloud KMS signs a digest.** The service computes SHA-256 of the JWS signing input and sends that to
`asymmetricSign`. KMS returns a DER-encoded ECDSA signature, which must be converted to the 64-byte `r || s` form JWS
uses.

This needs a DID method whose document the issuer can update (`did:web`, `did:webvh` and similar), not `did:key`.

## 5. Data model

Cloud SQL for PostgreSQL:

```sql
status_list (
  id             serial primary key,
  purpose        text,              -- 'revocation' | 'suspension'
  size           int,               -- at least 131072
  cursor         int default 0,     -- next n to hand out
  index_map      bytea,             -- shuffled 32-bit indexes, secret; STORAGE EXTERNAL
  state          text,              -- 'active' | 'full'
  dirty          boolean default false, -- set with every status change, cleared after a successful publish
  last_signed_at timestamptz,
  created_at     timestamptz
)

issuance (
  id             uuid primary key,
  credential_id  text,
  status         text,              -- 'valid' | 'suspended' | 'revoked'; null when issued without status
  sha256         bytea,             -- of the signed credential
  credential     text,              -- only if STORE_CREDENTIALS is on
  issued_by      text,              -- the IAP email
  issued_at      timestamptz,
  idempotency_key text unique       -- the Idempotency-Key header; retries return the same issuance
)

entry (                             -- PARTITION BY LIST (list_id): one partition table per list
  list_id        int,
  n              int,               -- position in the index map
  idx            int,               -- index_map[n], the statusListIndex
  issuance_id    uuid references issuance,
  primary key (list_id, n),
  unique (list_id, idx)
)

audit_log (ts, user_email, action, issuance_id, old_status, new_status, idempotency_key)
```

`index_map` is set to `STORAGE EXTERNAL` (`ALTER TABLE status_list ALTER COLUMN index_map SET STORAGE EXTERNAL`),
so it is stored uncompressed and reading one 4-byte slice with `substring` fetches only that slice, not the whole
512 KB value.

`entry` is partitioned by list, so each status list gets its own table, created together with the list. A
credential's status lives once, in `issuance.status`. Each list's bitstring is built from it: a revocation list has a
1 where the issuance is `revoked`, a suspension list where it is `suspended`.

This database is the only record of which index belongs to which credential. Back it up (Cloud SQL automated
backups with point-in-time recovery): without it, a credential can no longer be revoked.

## 6. Allocating indexes

- **Shuffled index map, one per list.** When a list is created, the service:
  1. writes the integers `0 … size-1` as fixed-width 32-bit values (512 KB for 131,072 entries);
  2. shuffles them once with Fisher–Yates, using a cryptographically secure random number generator;
  3. stores the result as `status_list.index_map`, and creates the list's `entry` partition.
- **Allocating**, inside the issuing transaction:

  ```sql
  UPDATE status_list SET cursor = cursor + 1
   WHERE id = $list AND state = 'active' AND cursor < size
  RETURNING cursor - 1 AS n;
  -- idx = the 4 bytes of index_map at offset 4*n
  INSERT INTO entry (list_id, n, idx, issuance_id) VALUES ($list, n, idx, $issuance);
  ```

  The `UPDATE` locks the list's row, so two requests can never get the same `n`. Do not use an auto-increment ID as
  `n`: sequences skip values after a failed transaction, and those slots would be lost.
- **Indexes say nothing about issuance order or time**, as long as `index_map` stays secret. It never leaves the
  database.
- **List size: at least 131,072 entries**, the W3C herd privacy minimum (16 KB uncompressed).
- **Rollover.** When a list passes 80%, the next one for that purpose is created. New allocations keep going to the
  older active list until it is `full` (its `cursor` reaches `size`); only then does the newer one start taking
  them. A `full` list's entries stay live.
- **Revocation and suspension together.** With `revocation+suspension`, the credential takes an entry in the active
  revocation list and one in the active suspension list, in the same transaction.
- **Never reused.** An index stays with its credential after the credential expires.

## 7. Issuing a credential

`POST /v1/credentials`

```json
{
  "status": "revocation+suspension",
  "credential": {
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://example.org/contexts/membership/v1"],
    "type": ["VerifiableCredential", "MembershipCredential"],
    "issuer": "did:web:issuer.example",
    "credentialSubject": { "id": "did:example:holder", "memberOf": "Example Club" }
  }
}
```

`status` is `none`, `revocation`, or `revocation+suspension`.

1. **Check the upload.**
   - It is a JSON object with the VC 2.0 context first in `@context`, and `type` includes `VerifiableCredential`.
   - `issuer` (a string, or an object's `id`) equals `ISSUER_DID`. If absent, the service sets it.
   - There is no `proof` and no `credentialStatus`.
   - `validFrom`, if present, is a valid date-time; `validUntil`, if present, is after it.
   - The size is under `MAX_CREDENTIAL_BYTES` (default 64 KB).
2. **Allocate** (unless `status` is `none`), as in [section 6](#6-allocating-indexes), and add `credentialStatus`:

   ```json
   "credentialStatus": [
     {
       "id": "https://status.issuer.example/lists/7#48213",
       "type": "BitstringStatusListEntry",
       "statusPurpose": "revocation",
       "statusListIndex": "48213",
       "statusListCredential": "https://status.issuer.example/lists/7"
     },
     {
       "id": "https://status.issuer.example/lists/8#90377",
       "type": "BitstringStatusListEntry",
       "statusPurpose": "suspension",
       "statusListIndex": "90377",
       "statusListCredential": "https://status.issuer.example/lists/8"
     }
   ]
   ```

3. **Fill in.** Set `id` to `urn:uuid:<new UUID>` if absent, and `validFrom` to now if absent.
4. **Sign** a JWS:
   - header: `{"alg": "ES256", "typ": "vc+jwt", "cty": "vc", "kid": "<VERIFICATION_METHOD>"}`;
   - payload: the credential, unchanged;
   - signature from the key.
5. **Commit** the issuance and its entries in the same transaction as the allocation. If signing fails, the
   whole transaction rolls back, including the `cursor` update, so no `n` is lost. Signing happens inside the
   transaction, so the list's row stays locked for the length of the KMS call. With one user that is acceptable.
6. **Return**

   ```json
   {
     "issuanceId": "6a2f...",
     "credentialId": "urn:uuid:...",
     "credential": "<compact JWS, application/vc+jwt>"
   }
   ```

A retry with the same `Idempotency-Key` header returns the same issuance.

The list does not need republishing when a credential is issued: a new entry starts as 0 (valid), which is already
what the published list says.

## 8. Changing status and publishing

### 8.1 Status changes

`PATCH /v1/credentials/{issuanceId}` with `{"status": "suspended" | "valid" | "revoked"}`.

```
valid ⇄ suspended
valid → revoked
suspended → revoked        (revoked is final)
```

Any other transition returns `409 Conflict`. A credential issued with `revocation` only cannot be suspended.

In one transaction the service updates `issuance.status`, writes the audit log, locks the affected lists' rows and
sets their `dirty` flag. It then rebuilds, signs and uploads each affected list **in the same request**, clears
`dirty` once the upload succeeds, and returns only once the new list is in the bucket. Revocation therefore reaches
verifiers within one `cache_ttl`.

If the upload fails after the commit, the request returns an error and the list stays `dirty`. The refresh job
([section 8.3](#83-refresh)) republishes every `dirty` list on its next run, so a committed status change is never
left unpublished for longer than one refresh interval.

### 8.2 Publish check

Before uploading a list, the service reads the object currently in the bucket and refuses to publish if:

1. any index that is set in the current revocation list is not set in the new one;
2. the list ID, size or purpose differ.

It writes with a Cloud Storage generation precondition (`ifGenerationMatch` set to the generation it read, or `0` for
a new list), so two requests can never overwrite each other's version.

### 8.3 Refresh

Cloud Scheduler calls `POST /internal/refresh` hourly. The service republishes every list that is `dirty`, and
re-signs every list whose `last_signed_at` is older than half of `list_validity`, so status changes are never stuck
unpublished and published lists never expire while the service is healthy.

| Setting | Default | Sets | Effect |
|---|---|---|---|
| `cache_ttl` | 5 minutes | `Cache-Control: max-age`, `credentialSubject.ttl` | How long after a revocation verifiers may still see the old list |
| `list_validity` | 7 days | `validUntil` | How long lists stay valid if the service stops |

### 8.4 What gets signed

A `BitstringStatusListCredential`, signed with the same key and `kid` as the credentials:

```json
{
  "@context": ["https://www.w3.org/ns/credentials/v2"],
  "id": "https://status.issuer.example/lists/7",
  "type": ["VerifiableCredential", "BitstringStatusListCredential"],
  "issuer": "did:web:issuer.example",
  "validFrom": "2026-12-18T10:00:00Z",
  "validUntil": "2026-12-25T10:00:00Z",
  "credentialSubject": {
    "id": "https://status.issuer.example/lists/7#list",
    "type": "BitstringStatusList",
    "statusPurpose": "revocation",
    "encodedList": "uH4sIAAAAAAAA...",
    "ttl": 300000
  }
}
```

`encodedList` is the bitstring, GZIP-compressed and multibase base64url-encoded (`u` prefix). The whole credential is
signed as a VC-JOSE JWS (`typ: vc+jwt`), the same way the credentials are.

### 8.5 Serving from Cloud Storage

- **Bucket:** holds only signed lists. Uniform bucket-level access, public access prevention off for this bucket only,
  `allUsers` granted `roles/storage.objectViewer`. Object versioning on.
- **Object names:** `lists/<list-id>`.
- **Metadata on every upload:** `Content-Type: application/vc+jwt` and
  `Cache-Control: public, max-age=<cache_ttl>`. Set `Cache-Control` explicitly: Cloud Storage serves public objects
  with `max-age=3600` when none is set, which would delay revocations by an hour.
- **Domain:** an external HTTPS load balancer with a backend bucket and Cloud CDN, on a domain the issuer controls,
  for example `https://status.issuer.example/lists/7`. The list URL is written into every credential and cannot
  change, so do not use `storage.googleapis.com` URLs.
- **No authentication** for verifiers. CDN caching also means verifiers' fetches reach the bucket less often, which
  leaks less about when credentials are presented.

## 9. API and UI

```
POST  /v1/credentials                 {status, credential}   → signed credential
GET   /v1/credentials                                        → issuances (no credential bodies)
GET   /v1/credentials/{issuanceId}                           → issuance + current status
PATCH /v1/credentials/{issuanceId}    {status}               → 200 | 409
POST  /internal/refresh                                      (Cloud Scheduler only)
```

A small web UI served by the same service lets the user paste or upload the credential JSON, pick the status option,
download the signed result, and revoke or suspend earlier credentials.

## 10. Key rotation and compromise

**Rotation.** Credentials signed with the old key must keep verifying, so the old verification method stays in the
DID document for as long as any credential signed with it is valid:

1. Create a new key and add it to the DID document as a new verification method.
2. Switch `KEY_REF` and `VERIFICATION_METHOD` and redeploy. New credentials and all re-signed lists use the new key.
3. Remove the old verification method only after the last credential signed with it has expired.

**If the key is compromised:**

1. Remove its verification method from the DID document. Every credential and list it signed stops verifying,
   including the genuine ones.
2. Create and deploy a new key, and re-sign every list.
3. Check the statuses in the database against the audit log, since an attacker may also have changed them.
4. Reissue the genuine credentials that are still needed, with the new key.

## 11. Operations

- **Least privilege:** the service account can call `asymmetricSign` on the one key, use Cloud SQL, and write to the
  one bucket. No one else gets `cloudkms.signerVerifier` on the key.
- **Audit log** of every sign, status change and refused publish, in the database and in Cloud Logging, with a log
  sink to a locked bucket so a database compromise cannot rewrite it.
- **Alerts** (Cloud Monitoring, from log-based metrics): refused publish; failed publish leaving a list `dirty`; DID check failing; a list not re-signed
  within half of `list_validity`; an unusual number of revocations or signings in a short time.
- **Availability:** verifiers only read the bucket through the CDN, so lists stay available and valid for one
  `list_validity` while the service is down.

## 12. Configuration

| Variable | Meaning |
|---|---|
| `ISSUER_DID`, `VERIFICATION_METHOD` | The issuer DID and the key's verification method |
| `KEY_KIND`, `KEY_REF` | `local` (Secret Manager secret) or `kms` (key version) |
| `ALLOWED_USER`, `SCHEDULER_ACCOUNT` | Who IAP lets in, and for which routes |
| `PUBLIC_BASE_URL` | Base of list URLs, for example `https://status.issuer.example` |
| `BUCKET` | The public bucket |
| `LIST_SIZE` | Entries per list, at least 131072 |
| `CACHE_TTL`, `LIST_VALIDITY` | See [section 8.3](#83-refresh) |
| `MAX_CREDENTIAL_BYTES`, `STORE_CREDENTIALS` | Upload limit; whether to keep full credentials |

## 13. Notes on the specs

- **Same issuer, same key for the list.** Bitstring Status List v1.0 (W3C Recommendation, 15 May 2025) has no
  issuer-matching step in its validation algorithm (section 3.2) and puts no restriction on which verification method
  secures the list. A list from the credential's own issuer, signed with the same key, is the simplest case it covers.
- **Same securing mechanism.** Section 3.6 says the list SHOULD be secured the same way as the credentials, with the
  same media type. Both are `application/vc+jwt` with ES256 here.
- **Herd privacy.** The spec's minimum list size is 131,072 entries, and indexes should be assigned randomly. The
  shuffled index map does both.
- **`ttl`.** The optional `credentialSubject.ttl` (milliseconds) tells verifiers how long to cache; keep
  `Cache-Control` in line with it.

Sources: [Bitstring Status List v1.0](https://www.w3.org/TR/vc-bitstring-status-list/),
[Cloud KMS: creating and validating signatures](https://cloud.google.com/kms/docs/create-validate-signatures),
[Cloud Storage: Cache-Control metadata](https://cloud.google.com/storage/docs/metadata#cache-control).

## 14. Open questions

1. The domain for list URLs. It goes into every credential and cannot change later.
2. Whether the user needs full credentials kept for re-download, or the hash is enough.
3. Whether to check uploads against a JSON Schema per credential type before signing.
4. Test credentials and lists against the issuer's target verifiers, including Credo.

## 15. Build plan

| Phase | Builds | Done when |
|---|---|---|
| **1. Sign with a local key** | Cloud Run service, upload checks, VC-JOSE signing with a Secret Manager key, `status: none` | A credential signed by the service verifies against the issuer's `did:web` |
| **2. Status lists** | Cloud SQL schema with partitioned `entry` and the shuffled index map, allocation, status changes, publish check, bucket upload with correct metadata, refresh job | A credential carries `credentialStatus`; after revoking it, a verifier fetching the list sees it revoked within `cache_ttl` |
| **3. Cloud KMS and DID check** | KMS signing (digest, DER to `r \|\| s`), hourly DID check, load balancer, CDN and custom domain | Credentials and lists signed by the KMS key verify in the issuer's target verifiers, including Credo |
| **4. Sign-in and UI** | IAP, audit log, web UI | Only the allowed account gets in; every sign and status change is in the audit log |
