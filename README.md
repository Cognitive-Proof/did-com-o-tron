# did-com-o-tron

A C2PA signer that gets CAWG identity (and consent) assertions signed by people's wallets over
DIDComm v2. See [PLAN.md](PLAN.md) for the design and milestones, and
[docs/protocols/cawg-signoff-1.0.md](docs/protocols/cawg-signoff-1.0.md) for the protocol.

**Status: milestone 2.** You can upload an image, see its Content Credentials, re-sign it as an
edit by did-com-o-tron (the upload and any manifest it already had become the parent ingredient),
and download the result. You can also add a CAWG identity assertion (`cawg.x509.cose`) signed by a
**test wallet**, a local stand-in for the person's wallet. did-com-o-tron checks the wallet's
certificate chain itself, verifies its signature against the certificate, and the wallet checks
what it is signing. This is flow 1 without DIDComm, which comes in milestone 3.

## Run locally

Requires Rust 1.85+, Node 20+, and OpenSSL 3 (`brew install openssl@3`).

```bash
./scripts/make-pki.sh
```

```bash
cd web && npm install && npm run build && cd ..
```

```bash
cargo run -p api
```

Open http://localhost:8080. For live UI editing, run `npm run dev` in `web/` (port 5173), which
proxies `/api` to the server on port 8080.

```bash
cargo test
```

The tests sign `fixtures/sample.jpg`, check that the result validates as **Trusted** against the
test root, and check that re-signing keeps the prior manifest as the parent ingredient. The
identity tests cover a trusted wallet-signed identity assertion and the cases that must fail: the
wallet refuses unannounced assertions, a signature that doesn't match the certificate, a chain
that doesn't lead to the CAWG root, and a malformed signature.

## Configuration

| Env var | Default | |
|---|---|---|
| `PORT` | `8080` | |
| `PKI_DIR` | `pki` | Test PKI from `scripts/make-pki.sh`. Individual files can be overridden with `PKI_<NAME>` (e.g. `PKI_CLAIM_SIGNER_KEY`). |
| `WEB_DIST` | `web/dist` | Built UI |
| `TSA_URL` | unset | Optional RFC 3161 time-stamp authority for the claim signature |
| `SESSION_TTL_SECS` | `3600` | Uploads are kept in memory only |
| `STUB_WALLET` | on | Set to `0` to turn off the test wallet. It is also off when `participant.*` is missing from the PKI. |

The PKI is **test-only**. Its keys are git-ignored, and signed output is only trusted by validators
configured with the test roots. `make-pki.sh` writes `pki/c2patool.toml`, which trusts both the
C2PA root (claim signer) and the CAWG root (identity signers):

```bash
c2patool --settings pki/c2patool.toml signed.jpg
```

Identity-signed assets are not time-stamped yet, even when `TSA_URL` is set.

## Layout

```
server/crates/signer   C2PA pipeline (inspect, sign as edit, wallet-signed CAWG identity, X.509 checks)
server/crates/api      axum server: /api/sessions…, serves web/dist
web/                   Vite + React UI
scripts/make-pki.sh    test PKI (claim signer, CAWG participant/agent certs)
fixtures/              test images
```
