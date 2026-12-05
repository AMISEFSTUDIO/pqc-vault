use pqc_vault::vault::{decrypt_bytes, encrypt_bytes, sign_bytes, verify_bytes, KeyBundle};

#[test]
fn hybrid_vault_encrypt_decrypt_with_argon2_passphrase() {
    let pass = "quantum-resistant-passphrase-2026";
    let bundle = KeyBundle::generate(Some(pass)).unwrap();
    let secret_payload = b"API_KEY=sk_live_pqc_998877665544332211\nSEED=entropy";

    let mut env = encrypt_bytes(&bundle.public, secret_payload).unwrap();
    let recovered = decrypt_bytes(&bundle, Some(pass), &env).unwrap();
    assert_eq!(recovered, secret_payload);

    // Wrong passphrase must fail
    assert!(decrypt_bytes(&bundle, Some("wrong-pass"), &env).is_err());

    // Tampered ciphertext must fail
    env.ciphertext_b64 = "AAAA".to_string();
    assert!(decrypt_bytes(&bundle, Some(pass), &env).is_err());
}

#[test]
fn hybrid_detached_signature_sign_and_verify() {
    let bundle = KeyBundle::generate(None).unwrap();
    let artifact = b"Release binary v1.0.0 built by AMISEF";
    let sig = sign_bytes(&bundle, None, artifact).unwrap();

    verify_bytes(&bundle.public, artifact, &sig).unwrap();

    // Modified artifact must fail
    let tampered = b"Release binary v1.0.0 built by EVIL";
    assert!(verify_bytes(&bundle.public, tampered, &sig).is_err());
}
