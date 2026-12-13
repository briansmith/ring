use ring::{ml_dsa, rand};

macro_rules! check_parameter_set {
    ($name:ident, $api:ident) => {
        #[test]
        fn $name() {
            let rng = rand::SystemRandom::new();
            let signing_key = ml_dsa::$api::SigningKey::generate(&rng).unwrap();
            let verifying_key = signing_key.verifying_key();
            let message = b"post-quantum signatures";
            let signature = signing_key.sign(message, &rng).unwrap();

            assert_eq!(
                ml_dsa::$api::VerifyingKey::from_bytes(&verifying_key.to_bytes())
                    .unwrap()
                    .verify(message, &signature),
                Ok(())
            );

            let decoded_signature =
                ml_dsa::$api::Signature::from_bytes(&signature.to_bytes()).unwrap();
            assert_eq!(verifying_key.verify(message, &decoded_signature), Ok(()));
            assert!(
                verifying_key
                    .verify(b"modified message", &decoded_signature)
                    .is_err()
            );
        }
    };
}

check_parameter_set!(ml_dsa_44_round_trip, ml_dsa_44);
check_parameter_set!(ml_dsa_65_round_trip, ml_dsa_65);
check_parameter_set!(ml_dsa_87_round_trip, ml_dsa_87);

#[test]
fn ml_dsa_65_context_is_bound_to_signature() {
    let rng = rand::SystemRandom::new();
    let signing_key = ml_dsa::ml_dsa_65::SigningKey::generate(&rng).unwrap();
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
