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

echo "6) Test X25519 seal/open, 0600 perms, --pass-file, CLUSTER_CRYPT_PASS, v1 compat, uuid, recursive hash"
"$BIN" x25519-keygen -o "$TMP/alice" >/dev/null
"$BIN" x25519-keygen -o "$TMP/bob" >/dev/null
PERM=$(stat -c '%a' "$TMP/alice.xkey")
test "$PERM" = "600"
"$BIN" seal "$TMP/msg.txt" -k "$TMP/alice.xpub" -o "$TMP/msg.sealed" >/dev/null
"$BIN" open "$TMP/msg.sealed" -k "$TMP/alice.xkey" -o "$TMP/msg.opened" >/dev/null
cmp -s "$TMP/msg.txt" "$TMP/msg.opened"
if "$BIN" open "$TMP/msg.sealed" -k "$TMP/bob.xkey" -o "$TMP/msg.bad" >/dev/null 2>&1; then
  echo "FAIL: wrong X25519 key should fail"
  exit 1
fi

printf "SecretFromFile99\n" > "$TMP/pass.txt"
"$BIN" encrypt "$TMP/msg.txt" --pass-file "$TMP/pass.txt" --format v2 --rounds 10000 -o "$TMP/msg.v2.ccrypt" >/dev/null
head -n 1 "$TMP/msg.v2.ccrypt" | grep -q '^#CLUSTER_CRYPT v2 chacha20-poly1305 10000 '
"$BIN" decrypt "$TMP/msg.v2.ccrypt" --pass-file "$TMP/pass.txt" -o "$TMP/msg.v2.dec" >/dev/null
cmp -s "$TMP/msg.txt" "$TMP/msg.v2.dec"

CLUSTER_CRYPT_PASS="EnvSecret2026" "$BIN" encrypt "$TMP/msg.txt" -o "$TMP/msg.env.ccrypt" >/dev/null
CLUSTER_CRYPT_PASS="EnvSecret2026" "$BIN" decrypt "$TMP/msg.env.ccrypt" -o "$TMP/msg.env.dec" >/dev/null
cmp -s "$TMP/msg.txt" "$TMP/msg.env.dec"

if [ -f "examples/sample_message.txt.ccrypt" ]; then
  "$BIN" decrypt "examples/sample_message.txt.ccrypt" -p "DemoAuditPass2026" -o "$TMP/v1.dec" >/dev/null
  cmp -s "examples/sample_message.txt" "$TMP/v1.dec"
fi

"$BIN" uuid | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'

mkdir -p "$TMP/dir/sub"
printf "a" > "$TMP/dir/a.txt"
printf "b" > "$TMP/dir/sub/b.txt"
"$BIN" hash -r "$TMP/dir" --algo sha256 | grep -q "sub/b.txt"

echo "7) Test RFC/NIST self-test, CLCRYPT3 multi-chunk streaming, stdin/stdout pipes, encrypted keys"
"$BIN" self-test | grep -q "ALL RFC/NIST SELF-TESTS PASSED!"

dd if=/dev/urandom of="$TMP/big.bin" bs=1024 count=140 2>/dev/null
"$BIN" encrypt "$TMP/big.bin" -p "StreamPass2026" -o "$TMP/big.ccrypt" >/dev/null
head -c 8 "$TMP/big.ccrypt" | grep -q '^CLCRYPT3$'
"$BIN" decrypt "$TMP/big.ccrypt" -p "StreamPass2026" -o "$TMP/big.dec" >/dev/null
cmp -s "$TMP/big.bin" "$TMP/big.dec"
if "$BIN" decrypt "$TMP/big.ccrypt" -p "WrongStreamPass" -o "$TMP/big.bad" >/dev/null 2>&1; then
  echo "FAIL: wrong CLCRYPT3 password should fail"
  exit 1
fi

PIPE_OUT=$(printf "pipe-secret-data" | "$BIN" encrypt - -p "PipePass" | "$BIN" decrypt - -p "PipePass")
test "$PIPE_OUT" = "pipe-secret-data"

"$BIN" keygen -o "$TMP/enc_id" --encrypt-key -p "KeyPass!" >/dev/null
grep -q '^#CLUSTER_CRYPT_KEY v1 scrypt ' "$TMP/enc_id.key"
"$BIN" sign "$TMP/msg.txt" -k "$TMP/enc_id.key" -p "KeyPass!" -o "$TMP/enc.sig" >/dev/null
"$BIN" verify "$TMP/msg.txt" "$TMP/enc.sig" -k "$TMP/enc_id.pub" | grep -q "VALID"
if "$BIN" sign "$TMP/msg.txt" -k "$TMP/enc_id.key" -p "BadKeyPass" -o "$TMP/enc_bad.sig" >/dev/null 2>&1; then
  echo "FAIL: wrong encrypted key password should fail"
  exit 1
fi

"$BIN" x25519-keygen -o "$TMP/enc_x" --encrypt-key -p "XPass!" >/dev/null
grep -q '^#CLUSTER_CRYPT_KEY v1 scrypt ' "$TMP/enc_x.xkey"
"$BIN" seal "$TMP/msg.txt" -k "$TMP/enc_x.xpub" -o "$TMP/enc_x.sealed" >/dev/null
"$BIN" open "$TMP/enc_x.sealed" -k "$TMP/enc_x.xkey" -p "XPass!" -o "$TMP/enc_x.out" >/dev/null
cmp -s "$TMP/msg.txt" "$TMP/enc_x.out"

echo "ALL CLUSTER-CRYPT TESTS PASSED!"
