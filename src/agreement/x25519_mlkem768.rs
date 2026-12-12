// Copyright 2026 The *ring* project authors.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.

//! The X25519MLKEM768 hybrid key agreement group for TLS 1.3.
//!
//! This implements the group's key-share encoding and shared-secret
//! computation. It does not implement TLS negotiation or the TLS key schedule.
//! See the [TLS hybrid ECDHE-MLKEM specification] for the wire format.
//!
//! [TLS hybrid ECDHE-MLKEM specification]: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/

use super::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use crate::{error::Unspecified, ml_kem, rand};
use zeroize::Zeroizing;

/// TLS Supported Groups identifier for X25519MLKEM768.
pub const GROUP_ID: u16 = 0x11ec;
/// Size of the X25519MLKEM768 client key share in bytes.
pub const CLIENT_KEY_SHARE_BYTES: usize = ml_kem::ENCAPSULATION_KEY_BYTES + 32;
/// Size of the X25519MLKEM768 server key share in bytes.
pub const SERVER_KEY_SHARE_BYTES: usize = ml_kem::CIPHERTEXT_BYTES + 32;
/// Size of the concatenated ML-KEM-768 and X25519 shared secret.
pub const SHARED_SECRET_BYTES: usize = ml_kem::SHARED_SECRET_BYTES + 32;

/// A client's ephemeral private keys and encoded TLS key share.
pub struct ClientKeyShare {
    x25519_private_key: EphemeralPrivateKey,
    mlkem_key_pair: ml_kem::KeyPair,
    encoded: [u8; CLIENT_KEY_SHARE_BYTES],
}

impl core::fmt::Debug for ClientKeyShare {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.debug_struct("ClientKeyShare").finish_non_exhaustive()
    }
}

impl ClientKeyShare {
    /// Generates a client key share using `rng`.
    ///
    /// The encoded share is the ML-KEM-768 encapsulation key followed by the
    /// X25519 ephemeral public key, as specified for the TLS ClientHello.
    pub fn generate(rng: &dyn rand::SecureRandom) -> Result<Self, Unspecified> {
        let x25519_private_key = EphemeralPrivateKey::generate(&X25519, rng)?;
        let x25519_public_key = x25519_private_key.compute_public_key()?;
        let mlkem_key_pair = ml_kem::DecapsulationKey::generate(rng)?;

        let mut encoded = [0u8; CLIENT_KEY_SHARE_BYTES];
        encoded[..ml_kem::ENCAPSULATION_KEY_BYTES]
            .copy_from_slice(&mlkem_key_pair.encapsulation_key().to_bytes());
        encoded[ml_kem::ENCAPSULATION_KEY_BYTES..].copy_from_slice(x25519_public_key.as_ref());

        Ok(Self {
            x25519_private_key,
            mlkem_key_pair,
            encoded,
        })
    }

    /// Returns the encoded client key share for the TLS ClientHello.
    pub fn as_bytes(&self) -> &[u8; CLIENT_KEY_SHARE_BYTES] {
        &self.encoded
    }

    /// Completes the key agreement with the server key share.
    ///
    /// `kdf` receives the 64-byte shared secret in the TLS-defined order:
    /// ML-KEM shared secret followed by the X25519 shared secret. The closure
    /// should apply the TLS 1.3 key schedule rather than use this value directly.
    pub fn complete<R>(
        self,
        server_key_share: &[u8],
        kdf: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, Unspecified> {
        if server_key_share.len() != SERVER_KEY_SHARE_BYTES {
            return Err(Unspecified);
        }

        let ciphertext =
            ml_kem::Ciphertext::from_bytes(&server_key_share[..ml_kem::CIPHERTEXT_BYTES])?;
        let server_x25519_public_key = &server_key_share[ml_kem::CIPHERTEXT_BYTES..];
        let peer_public_key = UnparsedPublicKey::new(&X25519, server_x25519_public_key);
        let x25519_private_key = self.x25519_private_key;
        let mlkem_key_pair = self.mlkem_key_pair;

        agree_ephemeral(x25519_private_key, &peer_public_key, |x25519_secret| {
            let mlkem_secret =
                Zeroizing::new(mlkem_key_pair.decapsulation_key().decapsulate(&ciphertext));
            let mut shared_secret = Zeroizing::new([0u8; SHARED_SECRET_BYTES]);
            shared_secret[..ml_kem::SHARED_SECRET_BYTES].copy_from_slice(&mlkem_secret[..]);
            shared_secret[ml_kem::SHARED_SECRET_BYTES..].copy_from_slice(x25519_secret);
            kdf(&shared_secret[..])
        })
    }
}

/// An encoded server key share for X25519MLKEM768.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerKeyShare([u8; SERVER_KEY_SHARE_BYTES]);

impl ServerKeyShare {
    /// Returns the encoded server key share for the TLS ServerHello.
    pub fn as_bytes(&self) -> &[u8; SERVER_KEY_SHARE_BYTES] {
        &self.0
    }
}

/// Processes a client key share and generates the server key share.
///
/// The returned shared secret is passed to `kdf` in the TLS-defined order:
/// ML-KEM shared secret followed by the X25519 shared secret. The closure
/// should apply the TLS 1.3 key schedule rather than use this value directly.
pub fn respond<R>(
    client_key_share: &[u8],
    rng: &dyn rand::SecureRandom,
    kdf: impl FnOnce(&[u8]) -> R,
) -> Result<(ServerKeyShare, R), Unspecified> {
    if client_key_share.len() != CLIENT_KEY_SHARE_BYTES {
        return Err(Unspecified);
    }

    let mlkem_encapsulation_key =
        ml_kem::EncapsulationKey::from_bytes(&client_key_share[..ml_kem::ENCAPSULATION_KEY_BYTES])?;
    let client_x25519_public_key = &client_key_share[ml_kem::ENCAPSULATION_KEY_BYTES..];
    let peer_public_key = UnparsedPublicKey::new(&X25519, client_x25519_public_key);

    let x25519_private_key = EphemeralPrivateKey::generate(&X25519, rng)?;
    let x25519_public_key = x25519_private_key.compute_public_key()?;

    let (server_key_share, key_material) =
        agree_ephemeral(x25519_private_key, &peer_public_key, |x25519_secret| {
            let (ciphertext, mlkem_secret) = mlkem_encapsulation_key.encapsulate(rng)?;
            let mlkem_secret = Zeroizing::new(mlkem_secret);
            let mut shared_secret = Zeroizing::new([0u8; SHARED_SECRET_BYTES]);
            shared_secret[..ml_kem::SHARED_SECRET_BYTES].copy_from_slice(&mlkem_secret[..]);
            shared_secret[ml_kem::SHARED_SECRET_BYTES..].copy_from_slice(x25519_secret);

            let mut encoded = [0u8; SERVER_KEY_SHARE_BYTES];
            encoded[..ml_kem::CIPHERTEXT_BYTES].copy_from_slice(ciphertext.as_bytes());
            encoded[ml_kem::CIPHERTEXT_BYTES..].copy_from_slice(x25519_public_key.as_ref());

            Ok::<_, Unspecified>((ServerKeyShare(encoded), kdf(&shared_secret[..])))
        })??;

    Ok((server_key_share, key_material))
}
