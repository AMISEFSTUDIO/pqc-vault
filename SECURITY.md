# Security Policy

**Maintainer & Copyright Holder:** AMISEF (`amisef.studio@gmail.com`)

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Cryptographic Design

`pqc-vault` provides hybrid post-quantum encryption and digital signatures for files, secrets, and backups:

- **Hybrid Asymmetric Encryption:** `X25519` + `ML-KEM-768` (FIPS 203) combined via `HKDF-SHA256` into a 256-bit `ChaCha20-Poly1305` file encryption key.
- **Passphrase Hardening:** Optional `Argon2id` key derivation protects private keybundles at rest.
- **Hybrid Digital Signatures:** `Ed25519` + `ML-DSA-65` (FIPS 204) over `BLAKE3` file digests and metadata context.
- **AAD Binding:** Envelope headers (magic, version, recipient fingerprint, BLAKE3 commitment) are authenticated via AEAD Associated Data.
- **Memory Hygiene:** Secret keys are zeroized on drop (`zeroize`).

## Reporting a Vulnerability

Please report security issues privately to **AMISEF** (`amisef.studio@gmail.com`) with reproduction details. Do not open public issues for unpatched vulnerabilities.
