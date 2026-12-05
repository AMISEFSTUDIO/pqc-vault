# pqc-vault

A practical **Post-Quantum File & Secret Encryption Vault and Hybrid Signer** in Rust.

Built for securing sensitive files, backups, credentials, and software artifacts against both classical attackers and future quantum computers ("Harvest Now, Decrypt Later").

---

## Features

- **Hybrid KEM Encryption (`ML-KEM-768` + `X25519`):** Ephemeral-static hybrid encapsulation combined with `HKDF-SHA256` and `ChaCha20-Poly1305` AEAD.
- **Passphrase-Protected Keybundles (`Argon2id`):** Private keys can be encrypted at rest with a user passphrase.
- **Hybrid Detached Signatures (`ML-DSA-65` + `Ed25519`):** Sign any file or release artifact with both classical and NIST FIPS 204 post-quantum signatures.
- **Tamper-Evident Envelopes (`.pqvault` / `.pqsig`):** Metadata and recipient fingerprints are authenticated in AEAD Associated Data.
- **Zero-Allocation Streaming Hashing (`BLAKE3`):** Fast integrity verification and key fingerprinting.

---

## Installation

```bash
git clone https://github.com/AMISEF/pqc-vault.git
cd pqc-vault
cargo build --release
```

## CLI Usage

```bash
# 1. Generate a hybrid keybundle (optionally protected with --passphrase)
pqc-vault keygen --out alice.pqkey --passphrase "strong-passphrase"

# 2. Encrypt a file for Alice using her keybundle's public keys
pqc-vault encrypt --key alice.pqkey --input secrets.tar --output secrets.tar.pqvault

# 3. Decrypt the vault file
pqc-vault decrypt --key alice.pqkey --passphrase "strong-passphrase" --input secrets.tar.pqvault --output secrets.tar

# 4. Sign and verify an artifact with hybrid ML-DSA-65 + Ed25519
pqc-vault sign --key alice.pqkey --passphrase "strong-passphrase" --input release.bin --output release.bin.pqsig
pqc-vault verify --key alice.pqkey --input release.bin --sig release.bin.pqsig

# 5. Inspect vault/signature metadata without decrypting
pqc-vault inspect --input secrets.tar.pqvault
```

---

## License & Copyright

MIT License — Copyright (c) 2026 **AMISEF**. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
