#!/usr/bin/env bash
# Generates TEST-ONLY PKI into ./pki (git-ignored). Adapted from consent-a-tron.
#   c2pa-root -> claim-signer  (ES256)   signs the C2PA claim (did-com-o-tron)
#   cawg-root -> participant   (Ed25519) signs cawg.identity in flow 1 (test wallet)
#   cawg-root -> agent         (Ed25519) signs cawg.identity in flow 2 (did-com-o-tron's agent)
#                remote-agent  (Ed25519) signs cawg.identity in flow 3 (test agent wallet)
# Each Ed25519 key doubles as that party's did:key, which is how a DIDComm
# connection is bound to its certificate.
# In deployed environments the same files are supplied as PKI_* env vars.
set -euo pipefail

OPENSSL="${OPENSSL:-$(brew --prefix openssl@3 2>/dev/null)/bin/openssl}"
[ -x "$OPENSSL" ] || OPENSSL=openssl
"$OPENSSL" version | grep -q '^OpenSSL 3' || { echo "OpenSSL 3 required (brew install openssl@3)"; exit 1; }

cd "$(dirname "$0")/.."
if [ -d pki ] && [ "${1:-}" != "--force" ]; then
  echo "pki/ already exists; pass --force to regenerate"; exit 1
fi
rm -rf pki && mkdir pki && cd pki

ca() { # name subject keyalg...
  local name=$1 subj=$2; shift 2
  "$OPENSSL" genpkey "$@" -out "$name.key"
  "$OPENSSL" req -new -x509 -key "$name.key" -out "$name.pem" -days 3650 -subj "$subj" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash"
}

leaf() { # name subject issuer eku san keyalg...
  local name=$1 subj=$2 issuer=$3 eku=$4 san=$5; shift 5
  "$OPENSSL" genpkey "$@" -out "$name.key"
  "$OPENSSL" req -new -key "$name.key" -out "$name.csr" -subj "$subj"
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=$eku"
    echo "subjectKeyIdentifier=hash"
    echo "authorityKeyIdentifier=keyid"
    [ -n "$san" ] && echo "subjectAltName=$san"
  } > "$name.ext"
  "$OPENSSL" x509 -req -in "$name.csr" -CA "$issuer.pem" -CAkey "$issuer.key" \
    -CAcreateserial -out "$name.pem" -days 825 -extfile "$name.ext"
  cat "$name.pem" "$issuer.pem" > "$name.chain.pem"
  rm "$name.csr" "$name.ext"
}

O="/C=US/O=did-com-o-tron Test"

ca c2pa-root "$O/CN=Test C2PA Root" -algorithm EC -pkeyopt ec_paramgen_curve:P-256
leaf claim-signer "$O/CN=did-com-o-tron Claim Signer" c2pa-root \
  "1.3.6.1.5.5.7.3.36" "" -algorithm EC -pkeyopt ec_paramgen_curve:P-256

ca cawg-root "$O/CN=Test CAWG Root" -algorithm EC -pkeyopt ec_paramgen_curve:P-256
leaf participant "$O/CN=Pat Participant" cawg-root \
  "emailProtection,1.3.6.1.5.5.7.3.36" "email:participant@example.com" -algorithm ED25519
leaf agent "$O/CN=did-com-o-tron Agent" cawg-root \
  "1.3.6.1.5.5.7.3.36" "URI:https://did-tron.cognitive-proof.com/" -algorithm ED25519
leaf remote-agent "$O/CN=Riley Remote Agent" cawg-root \
  "emailProtection,1.3.6.1.5.5.7.3.36" "email:agent@example.com" -algorithm ED25519

# The newly created test CA has no revoked certificates.
: > crl-index
cat > crl.cnf <<'EOF'
[ca]
default_ca = test
[test]
database = crl-index
certificate = cawg-root.pem
private_key = cawg-root.key
default_md = sha256
default_crl_hours = 24
EOF
"$OPENSSL" ca -config crl.cnf -gencrl -out crl.pem
"$OPENSSL" crl -in crl.pem -outform DER -out cawg-root.crl

# did-com-o-tron's own DID keys (did:web document): Ed25519 for
# authentication/assertion, X25519 for DIDComm key agreement.
"$OPENSSL" genpkey -algorithm ED25519 -out service-ed25519.key
"$OPENSSL" genpkey -algorithm X25519 -out service-x25519.key
# Signs the status lists, as a did:web of its own (/status/did.json).
"$OPENSSL" genpkey -algorithm ED25519 -out service-status.key

rm -f ./*.srl
chmod 600 ./*.key

# c2patool settings that trust the test roots, for checking signed output:
#   c2patool --settings pki/c2patool.toml signed.jpg
EKU=$'1.3.6.1.5.5.7.3.4\n1.3.6.1.5.5.7.3.36'
cat > c2patool.toml <<EOF
version = 1

[trust]
trust_config = """
$EKU
"""
trust_anchors = """
$(cat c2pa-root.pem)
"""

[cawg_trust]
verify_trust_list = true
trust_config = """
$EKU
"""
trust_anchors = """
$(cat cawg-root.pem)
"""
EOF
echo "Test PKI written to $(pwd)"
