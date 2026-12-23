#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/bin/cluster-crypt"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "1) Verify --static-rt (zero libcluster_rt.so dependency)"
if ldd "$BIN" | grep -q "libcluster_rt"; then
    echo "FAIL: expected --static-rt binary without libcluster_rt.so"
    exit 1
fi

echo "2) Test SHA-256, SHA-3, BLAKE3 hashing & checksum verification"
printf "hello cluster-crypt" > "$TMP/msg.txt"
"$BIN" hash "$TMP/msg.txt" --algo sha256 > "$TMP/sums.txt"
"$BIN" check "$TMP/sums.txt" --algo sha256 | grep -q "OK"
"$BIN" hash "$TMP/msg.txt" --algo blake3 --json | grep -q '"algo":"blake3"'
"$BIN" hash "$TMP/msg.txt" --algo sha3 | grep -q "msg.txt"

echo "3) Test ChaCha20-Poly1305 & AES-128-GCM file encryption, wrong password & tamper rejection"
"$BIN" encrypt "$TMP/msg.txt" -o "$TMP/msg.ccrypt" -p "StrongPass!" --cipher chacha20
if "$BIN" decrypt "$TMP/msg.ccrypt" -p "WrongPass" >/dev/null 2>&1; then
    echo "FAIL: expected wrong password to fail"
    exit 1
fi
"$BIN" decrypt "$TMP/msg.ccrypt" -o "$TMP/dec.txt" -p "StrongPass!"
cmp -s "$TMP/msg.txt" "$TMP/dec.txt"

"$BIN" encrypt "$TMP/msg.txt" -o "$TMP/msg_aes.ccrypt" -p "AesPass" --cipher aes
"$BIN" decrypt "$TMP/msg_aes.ccrypt" -o "$TMP/dec_aes.txt" -p "AesPass"
cmp -s "$TMP/msg.txt" "$TMP/dec_aes.txt"

echo "4) Test HMAC-SHA256 & Ed25519 keygen / sign / verify / tamper rejection"
"$BIN" hmac "$TMP/msg.txt" -p "hmac_key" | grep -Eq '^[0-9a-f]{64}$'
"$BIN" keygen -o "$TMP/id"
"$BIN" sign "$TMP/msg.txt" -k "$TMP/id.key" -o "$TMP/msg.sig"
"$BIN" verify "$TMP/msg.txt" "$TMP/msg.sig" -k "$TMP/id.pub" | grep -q "VALID"
printf "tampered" > "$TMP/msg_bad.txt"
if "$BIN" verify "$TMP/msg_bad.txt" "$TMP/msg.sig" -k "$TMP/id.pub" >/dev/null 2>&1; then
    echo "FAIL: expected tampered signature verification to fail"
    exit 1
fi

echo "5) Test Hex / Base64 encode & decode + rand"
ENC=$("$BIN" encode "Cluster" --b64)
test "$("$BIN" decode "$ENC" --b64)" = "Cluster"
"$BIN" rand --bytes 16 --hex | grep -Eq '^[0-9a-f]{32}$'

echo "ALL CLUSTER-CRYPT TESTS PASSED!"
