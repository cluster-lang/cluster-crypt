# cluster-crypt

> **Status:** Active development — ready for testing and real-world use. Built **100% in pure Cluster** (`.cl`) with **zero external dependencies** (`224 KB` self-contained Linux binary).

A fast, zero-dependency pure-Cluster cryptography CLI for hashing, authenticated file encryption, HMAC, Ed25519 digital signatures, Base64/Hex encoding, and cryptographic random token generation.

---

## Features
- **Hashing & Checksums (`hash`, `check`):** `SHA-256`, `SHA3-256`, `BLAKE3`, `SHA-1` with `--json` output and `sha256sum`-compatible `check`.
- **Authenticated Encryption (`encrypt`, `decrypt`):** `ChaCha20-Poly1305` (default) and `AES-128-GCM` with `/dev/urandom` salt + nonce and 256-round SHA-256 + HKDF-SHA256 key derivation.
- **HMAC & Digital Signatures (`hmac`, `keygen`, `sign`, `verify`):** `HMAC-SHA256` and `Ed25519` keypair generation, file signing, and signature verification.
- **Encoding & Random (`encode`, `decode`, `rand`):** `Hex` and `Base64` codecs + `/dev/urandom` token generation.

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
