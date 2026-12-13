use ring::{
    agreement::x25519_mlkem768::{self, CLIENT_KEY_SHARE_BYTES, SERVER_KEY_SHARE_BYTES},
    ml_kem, rand,
};

fn copy_shared_secret(secret: &[u8]) -> [u8; x25519_mlkem768::SHARED_SECRET_BYTES] {
    secret.try_into().unwrap()
}

#[test]
fn x25519_mlkem768_key_share_round_trip() {
    let rng = rand::SystemRandom::new();
    let client_key_share = x25519_mlkem768::ClientKeyShare::generate(&rng).unwrap();
    let client_key_share_bytes = *client_key_share.as_bytes();

    let (server_key_share, server_secret) =
        x25519_mlkem768::respond(&client_key_share_bytes, &rng, copy_shared_secret).unwrap();
    let client_secret = client_key_share
        .complete(server_key_share.as_bytes(), copy_shared_secret)
        .unwrap();

    assert_eq!(client_secret, server_secret);
}

#[test]
fn x25519_mlkem768_rejects_malformed_key_share_lengths() {
    let rng = rand::SystemRandom::new();
    let client_key_share = x25519_mlkem768::ClientKeyShare::generate(&rng).unwrap();
    let client_key_share_bytes = *client_key_share.as_bytes();

    assert!(
        x25519_mlkem768::respond(
            &client_key_share_bytes[..CLIENT_KEY_SHARE_BYTES - 1],
            &rng,
            |_| ()
        )
        .is_err()
    );
    assert!(
        client_key_share
            .complete(&[0u8; SERVER_KEY_SHARE_BYTES - 1], |_| ())
            .is_err()
    );
}

#[test]
fn x25519_mlkem768_rejects_all_zero_x25519_share() {
    let rng = rand::SystemRandom::new();
    let client_key_share = x25519_mlkem768::ClientKeyShare::generate(&rng).unwrap();
    let mut client_key_share_bytes = *client_key_share.as_bytes();
    client_key_share_bytes[ml_kem::ENCAPSULATION_KEY_BYTES..].fill(0);

    assert!(x25519_mlkem768::respond(&client_key_share_bytes, &rng, |_| ()).is_err());
}
