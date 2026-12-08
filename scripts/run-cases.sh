#!/usr/bin/env bash
# Builds the verifier's test cases (flows 1–3, consent and delegation, each
# with one thing changed) and checks that `verify` reports the expected
# code and verdict for each, consent-a-tron style. Logs: out/cases/*.log.
set -uo pipefail
cd "$(dirname "$0")/.."

cargo build -q -p api --bins || exit 1
BIN=target/debug
OUT=out/cases
rm -rf "$OUT" && mkdir -p "$OUT"
[ -d pki ] || ./scripts/make-pki.sh >/dev/null

"$BIN/make-cases" "$OUT" >/dev/null || exit 1

pass=0 fail=0
expect() { # name code exit [verify-args...]
  local name=$1 code=$2 want_exit=$3; shift 3
  local log="$OUT/$name.log"
  "$BIN/verify" "$@" >"$log" 2>&1
  local got_exit=$?
  if grep -q -- "$code" "$log" && [ "$got_exit" = "$want_exit" ]; then
    echo "PASS  $name  ($code)"; pass=$((pass + 1))
  else
    echo "FAIL  $name  wanted $code exit=$want_exit, got exit=$got_exit"; sed 's/^/      /' "$log"; fail=$((fail + 1))
  fi
}

for dir in "$OUT"/*/; do
  name=$(basename "$dir")
  code=$(sed -n 1p "$dir/expect")
  verdict=$(sed -n 2p "$dir/expect")
  [ "$verdict" = valid ] && want=0 || want=1
  expect "$name" "$code" "$want" "$dir/signed.jpg"
done

# A reader without the status list: the revoked grant can't be seen.
expect revoked_offline "cawg.delegation.status_unchecked" 0 "$OUT/revoked/signed.jpg" --offline
# An asset with no Content Credentials at all.
expect unsigned "C2PA manifest: none" 1 fixtures/sample.jpg --offline

echo; echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
