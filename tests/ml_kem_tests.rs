extern crate alloc;

use ring::{ml_kem::DecapsulationKey, rand};

#[test]
fn ml_kem_768_round_trip() {
    let rng = rand::SystemRandom::new();
    let key_pair = DecapsulationKey::generate(&rng).unwrap();
    let (ciphertext, sender_secret) = key_pair.encapsulation_key().encapsulate(&rng).unwrap();
    let receiver_secret = key_pair.decapsulation_key().decapsulate(&ciphertext);
    assert_eq!(sender_secret, receiver_secret);

    let encoded = key_pair.encapsulation_key().to_bytes();
    let parsed = ring::ml_kem::EncapsulationKey::from_bytes(&encoded).unwrap();
    let (ciphertext, sender_secret) = parsed.encapsulate(&rng).unwrap();
    assert_eq!(
        sender_secret,
        key_pair.decapsulation_key().decapsulate(&ciphertext)
    );

    let seed = key_pair.decapsulation_key().to_seed().unwrap();
    let restored = DecapsulationKey::from_seed(&seed).unwrap();
    assert_eq!(restored.encapsulation_key().to_bytes(), encoded);
    assert_eq!(
        restored.decapsulation_key().decapsulate(&ciphertext),
        sender_secret
    );
}

#[cfg(feature = "ml-kem-test-vectors")]
#[test]
fn ml_kem_768_deterministic_and_seed_round_trip() {
    let seed = [7u8; 64];
    let key_pair = DecapsulationKey::from_seed(&seed).unwrap();
    let message = [9u8; 32];
    let (ciphertext, sender_secret) = key_pair
        .encapsulation_key()
        .encapsulate_deterministic(&message);
    let receiver_secret = key_pair.decapsulation_key().decapsulate(&ciphertext);
    assert_eq!(sender_secret, receiver_secret);

    let restored =
        DecapsulationKey::from_seed(&key_pair.decapsulation_key().to_seed().unwrap()).unwrap();
    let receiver_secret = restored.decapsulation_key().decapsulate(&ciphertext);
    assert_eq!(sender_secret, receiver_secret);
}

macro_rules! check_ml_kem_parameter_set {
    ($name:ident, $api:ident) => {
        #[test]
        fn $name() {
            let rng = rand::SystemRandom::new();
            let key_pair = ring::ml_kem::$api::DecapsulationKey::generate(&rng).unwrap();
            let encapsulation_key = ring::ml_kem::$api::EncapsulationKey::from_bytes(
                &key_pair.encapsulation_key().to_bytes(),
            )
            .unwrap();
            let (ciphertext, sender_secret) = encapsulation_key.encapsulate(&rng).unwrap();
            assert_eq!(
                key_pair.decapsulation_key().decapsulate(&ciphertext),
                sender_secret
            );
            assert_eq!(
                ring::ml_kem::$api::Ciphertext::from_bytes(ciphertext.as_bytes()).unwrap(),
                ciphertext
            );
        }
    };
}

check_ml_kem_parameter_set!(ml_kem_512_round_trip, ml_kem_512);
check_ml_kem_parameter_set!(ml_kem_1024_round_trip, ml_kem_1024);
