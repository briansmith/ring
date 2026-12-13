#![cfg(feature = "slh-dsa")]

use ring::{rand, slh_dsa};

#[test]
fn slh_dsa_shake_128f_round_trip() {
    let rng = rand::SystemRandom::new();
    let signing_key = slh_dsa::slh_dsa_shake_128f::SigningKey::generate(&rng).unwrap();
    let verifying_key = signing_key.verifying_key();
    let message = b"post-quantum signatures";
    let signature = signing_key.sign(message, &rng).unwrap();

    assert_eq!(
        slh_dsa::slh_dsa_shake_128f::VerifyingKey::from_bytes(&verifying_key.to_bytes())
            .unwrap()
            .verify(message, &signature),
        Ok(())
    );

    let decoded_signature =
        slh_dsa::slh_dsa_shake_128f::Signature::from_bytes(&signature.to_bytes()).unwrap();
    assert_eq!(verifying_key.verify(message, &decoded_signature), Ok(()));
    assert!(
        verifying_key
            .verify(b"modified message", &decoded_signature)
            .is_err()
    );
}

#[test]
fn slh_dsa_shake_128f_context_is_bound_to_signature() {
    let rng = rand::SystemRandom::new();
    let signing_key = slh_dsa::slh_dsa_shake_128f::SigningKey::generate(&rng).unwrap();
    let verifying_key = signing_key.verifying_key();
    let signature = signing_key
        .sign_with_context(b"message", b"protocol-v1", &rng)
        .unwrap();

    assert_eq!(
        verifying_key.verify_with_context(b"message", b"protocol-v1", &signature),
        Ok(())
    );
    assert!(
        verifying_key
            .verify_with_context(b"message", b"protocol-v2", &signature)
            .is_err()
    );
    assert!(
        signing_key
            .sign_with_context(b"message", &[0; 256], &rng)
            .is_err()
    );
}

#[test]
fn slh_dsa_shake_128f_seed_and_private_key_round_trip() {
    let seed = [42; slh_dsa::slh_dsa_shake_128f::SEED_BYTES];
    let signing_key = slh_dsa::slh_dsa_shake_128f::SigningKey::from_seed(&seed);
    let signing_key_bytes = signing_key.to_bytes();
    let decoded = slh_dsa::slh_dsa_shake_128f::SigningKey::from_bytes(&signing_key_bytes).unwrap();
    let message = b"private key serialization";
    let signature = decoded.sign(message, &rand::SystemRandom::new()).unwrap();

    assert_eq!(
        signing_key.verifying_key().verify(message, &signature),
        Ok(())
    );

    let mut corrupted_key_bytes = signing_key_bytes;
    corrupted_key_bytes[slh_dsa::slh_dsa_shake_128f::PRIVATE_KEY_BYTES - 1] ^= 1;
    assert!(slh_dsa::slh_dsa_shake_128f::SigningKey::from_bytes(&corrupted_key_bytes).is_err());
}
