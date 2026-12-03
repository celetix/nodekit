use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData, SigningKey};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _, UnparsedPublicKey},
};

#[test]
fn generated_p256_keys_are_distinct_and_sign_with_their_own_public_key() {
    let node_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let keys = [&node_key, &ca_key];
    let message = b"nodekit key-generation regression test";

    for (index, key) in keys.iter().enumerate() {
        assert_eq!(key.algorithm(), &PKCS_ECDSA_P256_SHA256);
        let spki = key.subject_public_key_info();
        let raw = key.public_key_raw();
        assert_eq!(raw.len(), 65);
        assert_eq!(raw[0], 4);
        assert_ne!(spki.as_slice(), raw);

        let signature = key.sign(message).unwrap();
        let public_key = UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, raw);
        public_key.verify(message, &signature).unwrap();
        assert!(public_key.verify(b"changed message", &signature).is_err());

        // The same private key can later be imported by a TLS/signing backend.
        // PKCS#8 stays in memory; no PEM files or key material are printed.
        let restored = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            key.serialized_der(),
            &SystemRandom::new(),
        )
        .unwrap();
        assert_eq!(restored.public_key().as_ref(), raw);

        for other in &keys[index + 1..] {
            assert_ne!(spki, other.subject_public_key_info());
            assert!(
                UnparsedPublicKey::new(
                    &ring::signature::ECDSA_P256_SHA256_ASN1,
                    other.public_key_raw(),
                )
                .verify(message, &signature)
                .is_err()
            );
        }
    }
}
