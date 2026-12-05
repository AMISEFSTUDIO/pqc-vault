use anyhow::{anyhow, Result};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{
    Signature as EdSig, Signer as EdSigner, SigningKey, Verifier as EdVerifier, VerifyingKey,
};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

const SIG_CTX: &[u8] = b"AMISEF-PQC-VAULT-SIG-V1";
const HKDF_INFO_VAULT: &[u8] = b"AMISEF-PQC-VAULT-KEY-V1";
const VAULT_MAGIC: &str = "AMISEF-PQVAULT-V1";
const SIG_MAGIC: &str = "AMISEF-PQSIG-V1";

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct PublicBundle {
    pub x25519_pk_b64: String,
    pub mlkem768_ek_b64: String,
    pub ed25519_pk_b64: String,
    pub mldsa65_pk_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PlainSecretBundle {
    pub x25519_sk_b64: String,
    pub mlkem768_dk_b64: String,
    pub ed25519_sk_b64: String,
    pub mldsa65_sk_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "protection")]
pub enum SecretStorage {
    #[serde(rename = "plaintext")]
    Plaintext { secrets: PlainSecretBundle },
    #[serde(rename = "argon2id-chacha20poly1305")]
    Encrypted {
        salt_b64: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeyBundle {
    pub version: u16,
    pub fingerprint: String,
    pub public: PublicBundle,
    pub secret: SecretStorage,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct VaultEnvelope {
    pub magic: String,
    pub version: u16,
    pub recipient_fingerprint: String,
    pub ephem_x25519_pk_b64: String,
    pub mlkem768_ct_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DetachedSignature {
    pub magic: String,
    pub version: u16,
    pub signer_fingerprint: String,
    pub blake3_digest_hex: String,
    pub ed25519_sig_b64: String,
    pub mldsa65_sig_b64: String,
}

impl PublicBundle {
    pub fn fingerprint(&self) -> Result<String> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AMISEF-VAULT-FP-V1");
        hasher.update(self.x25519_pk_b64.as_bytes());
        hasher.update(self.mlkem768_ek_b64.as_bytes());
        hasher.update(self.ed25519_pk_b64.as_bytes());
        hasher.update(self.mldsa65_pk_b64.as_bytes());
        Ok(hasher.finalize().to_hex()[..32].to_string())
    }
}

impl KeyBundle {
    pub fn generate(passphrase: Option<&str>) -> Result<Self> {
        let x_sk = StaticSecret::random_from_rng(OsRng);
        let x_pk = X25519PublicKey::from(&x_sk);

        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|e| anyhow!("ML-KEM-768 keygen failed: {e}"))?;

        let ed_sk = SigningKey::generate(&mut OsRng);
        let ed_pk = ed_sk.verifying_key();

        let (dsa_pk, dsa_sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|e| anyhow!("ML-DSA-65 keygen failed: {e}"))?;

        let public = PublicBundle {
            x25519_pk_b64: B64.encode(x_pk.to_bytes()),
            mlkem768_ek_b64: B64.encode(ek.into_bytes()),
            ed25519_pk_b64: B64.encode(ed_pk.to_bytes()),
            mldsa65_pk_b64: B64.encode(dsa_pk.into_bytes()),
        };
        let fingerprint = public.fingerprint()?;

        let plain = PlainSecretBundle {
            x25519_sk_b64: B64.encode(x_sk.to_bytes()),
            mlkem768_dk_b64: B64.encode(dk.into_bytes()),
            ed25519_sk_b64: B64.encode(ed_sk.to_bytes()),
            mldsa65_sk_b64: B64.encode(dsa_sk.into_bytes()),
        };

        let secret = match passphrase {
            Some(pass) => {
                let mut salt = [0u8; 16];
                let mut nonce = [0u8; 12];
                OsRng.fill_bytes(&mut salt);
                OsRng.fill_bytes(&mut nonce);

                let mut kek = derive_argon2_key(pass, &salt)?;
                let cipher = ChaCha20Poly1305::new((&kek).into());
                kek.zeroize();

                let mut plain_json = serde_json::to_vec(&plain)?;
                let ct = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &plain_json,
                            aad: fingerprint.as_bytes(),
                        },
                    )
                    .map_err(|_| anyhow!("failed to encrypt keybundle"))?;
                plain_json.zeroize();

                SecretStorage::Encrypted {
                    salt_b64: B64.encode(salt),
                    nonce_b64: B64.encode(nonce),
                    ciphertext_b64: B64.encode(ct),
                }
            }
            None => SecretStorage::Plaintext { secrets: plain },
        };

        Ok(Self {
            version: 1,
            fingerprint,
            public,
            secret,
        })
    }

    pub fn unlock_secrets(&self, passphrase: Option<&str>) -> Result<PlainSecretBundle> {
        match &self.secret {
            SecretStorage::Plaintext { secrets } => Ok(secrets.clone()),
            SecretStorage::Encrypted {
                salt_b64,
                nonce_b64,
                ciphertext_b64,
            } => {
                let pass = passphrase.ok_or_else(|| {
                    anyhow!("keybundle is encrypted; --passphrase is required")
                })?;
                let salt = B64.decode(salt_b64)?;
                let nonce = B64.decode(nonce_b64)?;
                let ct = B64.decode(ciphertext_b64)?;

                let mut kek = derive_argon2_key(pass, &salt)?;
                let cipher = ChaCha20Poly1305::new((&kek).into());
                kek.zeroize();

                let mut pt = cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &ct,
                            aad: self.fingerprint.as_bytes(),
                        },
                    )
                    .map_err(|_| anyhow!("wrong passphrase or corrupted keybundle"))?;
                let parsed: PlainSecretBundle = serde_json::from_slice(&pt)?;
                pt.zeroize();
                Ok(parsed)
            }
        }
    }
}

fn derive_argon2_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

pub fn encrypt_bytes(public: &PublicBundle, plaintext: &[u8]) -> Result<VaultEnvelope> {
    let recipient_fp = public.fingerprint()?;

    let x_pk_bytes: [u8; 32] = B64
        .decode(&public.x25519_pk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid X25519 public key length"))?;
    let recipient_x_pk = X25519PublicKey::from(x_pk_bytes);

    let ek_bytes: [u8; ml_kem_768::EK_LEN] = B64
        .decode(&public.mlkem768_ek_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key length"))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
        .map_err(|e| anyhow!("invalid ML-KEM-768 encapsulation key: {e}"))?;

    let ephem_x_sk = EphemeralSecret::random_from_rng(OsRng);
    let ephem_x_pk = X25519PublicKey::from(&ephem_x_sk).to_bytes();
    let x_ss = ephem_x_sk.diffie_hellman(&recipient_x_pk);

    let (pq_ss, mlkem_ct) = ek
        .try_encaps()
        .map_err(|e| anyhow!("ML-KEM-768 encapsulation failed: {e}"))?;

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let mut sym_key = derive_vault_key(
        x_ss.as_bytes(),
        &pq_ss.into_bytes(),
        &ephem_x_pk,
        &nonce,
        &recipient_fp,
    )?;

    let aad = build_vault_aad(&recipient_fp, &ephem_x_pk, &mlkem_ct.clone().into_bytes());
    let cipher = ChaCha20Poly1305::new((&sym_key).into());
    sym_key.zeroize();

    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("AEAD encryption failed"))?;

    Ok(VaultEnvelope {
        magic: VAULT_MAGIC.to_string(),
        version: 1,
        recipient_fingerprint: recipient_fp,
        ephem_x25519_pk_b64: B64.encode(ephem_x_pk),
        mlkem768_ct_b64: B64.encode(mlkem_ct.into_bytes()),
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ct),
    })
}

pub fn decrypt_bytes(
    bundle: &KeyBundle,
    passphrase: Option<&str>,
    envelope: &VaultEnvelope,
) -> Result<Vec<u8>> {
    if envelope.magic != VAULT_MAGIC || envelope.version != 1 {
        return Err(anyhow!("unsupported vault envelope format"));
    }
    if envelope.recipient_fingerprint != bundle.fingerprint {
        return Err(anyhow!(
            "recipient fingerprint mismatch: envelope={} bundle={}",
            envelope.recipient_fingerprint,
            bundle.fingerprint
        ));
    }

    let secrets = bundle.unlock_secrets(passphrase)?;

    let mut x_sk_bytes: [u8; 32] = B64
        .decode(&secrets.x25519_sk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid X25519 secret key length"))?;
    let x_sk = StaticSecret::from(x_sk_bytes);
    x_sk_bytes.zeroize();

    let ephem_x_bytes: [u8; 32] = B64
        .decode(&envelope.ephem_x25519_pk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ephemeral X25519 public key"))?;
    let ephem_x_pk = X25519PublicKey::from(ephem_x_bytes);
    let x_ss = x_sk.diffie_hellman(&ephem_x_pk);

    let mut dk_bytes: [u8; ml_kem_768::DK_LEN] = B64
        .decode(&secrets.mlkem768_dk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ML-KEM-768 decapsulation key"))?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_bytes)
        .map_err(|e| anyhow!("invalid ML-KEM-768 decapsulation key: {e}"))?;
    dk_bytes.zeroize();

    let mlkem_ct_bytes: [u8; ml_kem_768::CT_LEN] = B64
        .decode(&envelope.mlkem768_ct_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext"))?;
    let mlkem_ct = ml_kem_768::CipherText::try_from_bytes(mlkem_ct_bytes)
        .map_err(|e| anyhow!("invalid ML-KEM-768 ciphertext: {e}"))?;
    let pq_ss = dk
        .try_decaps(&mlkem_ct)
        .map_err(|e| anyhow!("ML-KEM-768 decapsulation failed: {e}"))?;

    let nonce: [u8; 12] = B64
        .decode(&envelope.nonce_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid nonce length"))?;
    let ct = B64.decode(&envelope.ciphertext_b64)?;

    let mut sym_key = derive_vault_key(
        x_ss.as_bytes(),
        &pq_ss.into_bytes(),
        &ephem_x_bytes,
        &nonce,
        &envelope.recipient_fingerprint,
    )?;

    let aad = build_vault_aad(
        &envelope.recipient_fingerprint,
        &ephem_x_bytes,
        &mlkem_ct_bytes,
    );
    let cipher = ChaCha20Poly1305::new((&sym_key).into());
    sym_key.zeroize();

    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("AEAD decryption failed (wrong key or tampered ciphertext)"))
}

pub fn sign_bytes(
    bundle: &KeyBundle,
    passphrase: Option<&str>,
    data: &[u8],
) -> Result<DetachedSignature> {
    let secrets = bundle.unlock_secrets(passphrase)?;
    let digest = blake3::hash(data);
    let digest_bytes = digest.as_bytes();

    let mut ed_bytes: [u8; 32] = B64
        .decode(&secrets.ed25519_sk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 secret key"))?;
    let ed_sk = SigningKey::from_bytes(&ed_bytes);
    ed_bytes.zeroize();
    let ed_sig = ed_sk.sign(digest_bytes);

    let mut dsa_bytes: [u8; ml_dsa_65::SK_LEN] = B64
        .decode(&secrets.mldsa65_sk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 secret key"))?;
    let dsa_sk = ml_dsa_65::PrivateKey::try_from_bytes(dsa_bytes)
        .map_err(|e| anyhow!("invalid ML-DSA-65 secret key: {e}"))?;
    dsa_bytes.zeroize();
    let dsa_sig = dsa_sk
        .try_sign(digest_bytes, SIG_CTX)
        .map_err(|e| anyhow!("ML-DSA-65 signing failed: {e}"))?;

    Ok(DetachedSignature {
        magic: SIG_MAGIC.to_string(),
        version: 1,
        signer_fingerprint: bundle.fingerprint.clone(),
        blake3_digest_hex: digest.to_hex().to_string(),
        ed25519_sig_b64: B64.encode(ed_sig.to_bytes()),
        mldsa65_sig_b64: B64.encode(dsa_sig),
    })
}

pub fn verify_bytes(
    public: &PublicBundle,
    data: &[u8],
    sig: &DetachedSignature,
) -> Result<()> {
    if sig.magic != SIG_MAGIC || sig.version != 1 {
        return Err(anyhow!("unsupported detached signature format"));
    }
    let fp = public.fingerprint()?;
    if sig.signer_fingerprint != fp {
        return Err(anyhow!("signer fingerprint mismatch"));
    }

    let digest = blake3::hash(data);
    if digest.to_hex().as_str() != sig.blake3_digest_hex {
        return Err(anyhow!("BLAKE3 file digest mismatch (file modified)"));
    }

    let ed_pk_bytes: [u8; 32] = B64
        .decode(&public.ed25519_pk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 public key"))?;
    let ed_pk = VerifyingKey::from_bytes(&ed_pk_bytes)?;
    let ed_sig_bytes: [u8; 64] = B64
        .decode(&sig.ed25519_sig_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 signature"))?;
    ed_pk
        .verify(digest.as_bytes(), &EdSig::from_bytes(&ed_sig_bytes))
        .map_err(|_| anyhow!("Ed25519 signature verification failed"))?;

    let dsa_pk_bytes: [u8; ml_dsa_65::PK_LEN] = B64
        .decode(&public.mldsa65_pk_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 public key"))?;
    let dsa_pk = ml_dsa_65::PublicKey::try_from_bytes(dsa_pk_bytes)
        .map_err(|e| anyhow!("invalid ML-DSA-65 public key: {e}"))?;
    let dsa_sig_bytes: [u8; ml_dsa_65::SIG_LEN] = B64
        .decode(&sig.mldsa65_sig_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 signature"))?;

    if !dsa_pk.verify(digest.as_bytes(), &dsa_sig_bytes, SIG_CTX) {
        return Err(anyhow!("ML-DSA-65 signature verification failed"));
    }

    Ok(())
}

fn derive_vault_key(
    x_ss: &[u8; 32],
    pq_ss: &[u8; 32],
    ephem_x_pk: &[u8; 32],
    nonce: &[u8; 12],
    recipient_fp: &str,
) -> Result<[u8; 32]> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(x_ss);
    ikm[32..].copy_from_slice(pq_ss);

    let mut salt = Vec::with_capacity(44);
    salt.extend_from_slice(ephem_x_pk);
    salt.extend_from_slice(nonce);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    ikm.zeroize();

    let mut info = Vec::with_capacity(HKDF_INFO_VAULT.len() + recipient_fp.len());
    info.extend_from_slice(HKDF_INFO_VAULT);
    info.extend_from_slice(recipient_fp.as_bytes());

    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| anyhow!("HKDF key derivation failed"))?;
    Ok(okm)
}

fn build_vault_aad(recipient_fp: &str, ephem_x_pk: &[u8; 32], mlkem_ct: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(VAULT_MAGIC.len() + recipient_fp.len() + 32 + mlkem_ct.len());
    aad.extend_from_slice(VAULT_MAGIC.as_bytes());
    aad.extend_from_slice(recipient_fp.as_bytes());
    aad.extend_from_slice(ephem_x_pk);
    aad.extend_from_slice(mlkem_ct);
    aad
}
