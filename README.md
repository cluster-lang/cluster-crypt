# cluster-crypt

> **Status:** Active development — ready for testing and real-world use. Built **100% in pure Cluster** (`.cl`) with **zero external dependencies** (`224 KB` self-contained Linux binary).

A fast, zero-dependency pure-Cluster cryptography CLI for hashing, authenticated file encryption, HMAC, Ed25519 digital signatures, Base64/Hex encoding, and cryptographic random token generation.

---

## Features
- **Hashing & Checksums (`hash`, `check`):** `SHA-256`, `SHA3-256`, `BLAKE3`, `SHA-1` with `-r/--recursive` directory hashing, `--json` output, and `sha256sum`-compatible `check`.
- **Authenticated Streaming Encryption (`encrypt`, `decrypt`):** `ChaCha20-Poly1305` (default) and `AES-128-GCM` with fail-closed `/dev/urandom` salt + nonce, **RFC 7914 `scrypt` (`N=16384, r=8, p=1`)** memory-hard KDF, **64 KiB chunked `CLCRYPT3` streaming** (`stdin`/`stdout` `-` and multi-GB files), backward-compatible `v1`/`v2` decryption, explicit key zeroization, `--pass-file` / `CLUSTER_CRYPT_PASS`, and hidden `termios` TTY password prompts.
- **Asymmetric Public-Key Encryption (`x25519-keygen`, `seal`, `open`):** Ephemeral X25519 key agreement + `ChaCha20-Poly1305` authenticated file sealing (`#CLUSTER_CRYPT_PK v1`), with `0600` private key permissions and optional `--encrypt-key` passphrase protection (`#CLUSTER_CRYPT_KEY v1`).
- **HMAC & Digital Signatures (`hmac`, `keygen`, `sign`, `verify`):** `HMAC-SHA256` and `Ed25519` keypair generation (`0600` `.key`, optional `--encrypt-key`), file signing, and signature verification.
- **Encoding, Random, UUID & Self-Test (`encode`, `decode`, `rand`, `uuid`, `self-test`):** `Hex` and `Base64` codecs, `/dev/urandom` token generation, RFC 4122 UUID v4, and built-in RFC/NIST Known-Answer Test vector verification (`self-test`).

---

## Quick Start

```bash
# Hash & verify checksums
./bin/cluster-crypt hash file.bin --algo sha256 > sums.txt
./bin/cluster-crypt check sums.txt

# Encrypt & decrypt a file (ChaCha20-Poly1305 AEAD)
./bin/cluster-crypt encrypt secret.txt -o secret.ccrypt -p "MyPassphrase"
./bin/cluster-crypt decrypt secret.ccrypt -o secret.txt -p "MyPassphrase"

# Ed25519 keygen, sign & verify
./bin/cluster-crypt keygen -o release_key
./bin/cluster-crypt sign artifact.tar.gz -k release_key.key -o artifact.sig
./bin/cluster-crypt verify artifact.tar.gz artifact.sig -k release_key.pub
```

## License
See [LICENSE](LICENSE).
