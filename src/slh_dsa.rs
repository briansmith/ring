// Copyright 2026 The *ring* project authors.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.

//! Stateless Hash-Based Digital Signature Algorithm (SLH-DSA), standardized
//! in NIST FIPS 205.
//!
//! The 12 SHA2 and SHAKE parameter sets are available as separate modules.
//! `s` variants have smaller signatures, while `f` variants are faster.
//! Signatures range from 7,856 to 49,856 bytes; signing and verification also
//! use substantial stack space.

use crate::{error::Unspecified, rand};
use zeroize::Zeroize;

macro_rules! define_slh_dsa {
    ($module:ident, $parameter:ty, $n:expr, $signature_bytes:expr) => {
        /// API for the corresponding SLH-DSA parameter set.
        pub mod $module {
            use super::*;

            /// Encoded public key size in bytes.
            pub const PUBLIC_KEY_BYTES: usize = 2 * $n;
            /// Encoded private key size in bytes.
            pub const PRIVATE_KEY_BYTES: usize = 4 * $n;
            /// Seed size for deterministic key generation.
            pub const SEED_BYTES: usize = 3 * $n;
            /// Encoded signature size in bytes.
            pub const SIGNATURE_BYTES: usize = $signature_bytes;

            /// SLH-DSA signing key.
            pub struct SigningKey {
                inner: slh_dsa::SigningKey<$parameter>,
            }

            impl core::fmt::Debug for SigningKey {
                fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.debug_struct("SigningKey").finish_non_exhaustive()
                }
            }

            impl SigningKey {
                /// Generates a signing key using `rng`.
                pub fn generate(rng: &dyn rand::SecureRandom) -> Result<Self, Unspecified> {
                    let mut seed = [0u8; SEED_BYTES];
                    if let Err(error) = rng.fill(&mut seed) {
                        seed.zeroize();
                        return Err(error);
                    }
                    let key = Self::from_seed(&seed);
                    seed.zeroize();
                    Ok(key)
                }

                /// Initializes a signing key deterministically from a 3*n-byte seed.
                pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
                    // Seeded key generation preserves SecureRandom's fallible error path.
                    let inner = slh_dsa::SigningKey::<$parameter>::slh_keygen_internal(
                        &seed[..$n],
                        &seed[$n..2 * $n],
                        &seed[2 * $n..],
                    );
                    Self { inner }
                }

                /// Parses a serialized signing key.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
                    if bytes.len() != PRIVATE_KEY_BYTES {
                        return Err(Unspecified);
                    }

                    let mut seed = [0u8; SEED_BYTES];
                    seed.copy_from_slice(&bytes[..SEED_BYTES]);
                    let key = Self::from_seed(&seed);
                    seed.zeroize();

                    let mut encoded = key.to_bytes();
                    let is_valid = encoded.as_slice() == bytes;
                    encoded.zeroize();
                    if is_valid { Ok(key) } else { Err(Unspecified) }
                }

                /// Serializes this signing key.
                ///
                /// The returned byte array contains secret key material.
                pub fn to_bytes(&self) -> [u8; PRIVATE_KEY_BYTES] {
                    let mut encoded = self.inner.to_bytes();
                    let mut bytes = [0u8; PRIVATE_KEY_BYTES];
                    bytes.copy_from_slice(encoded.as_slice());
                    encoded.zeroize();
                    bytes
                }

                /// Returns the public key corresponding to this signing key.
                pub fn verifying_key(&self) -> VerifyingKey {
                    VerifyingKey {
                        inner: self.inner.as_ref().clone(),
                    }
                }

                /// Signs `message` with a fresh randomizer from `rng`.
                pub fn sign(
                    &self,
                    message: &[u8],
                    rng: &dyn rand::SecureRandom,
                ) -> Result<Signature, Unspecified> {
                    self.sign_with_context(message, &[], rng)
                }

                /// Signs `message` with a context string and fresh randomness from `rng`.
                ///
                /// The context must be at most 255 bytes long, as specified by FIPS 205.
                pub fn sign_with_context(
                    &self,
                    message: &[u8],
                    context: &[u8],
                    rng: &dyn rand::SecureRandom,
                ) -> Result<Signature, Unspecified> {
                    let mut randomizer = [0u8; $n];
                    if let Err(error) = rng.fill(&mut randomizer) {
                        randomizer.zeroize();
                        return Err(error);
                    }
                    let result =
                        self.inner
                            .try_sign_with_context(message, context, Some(&randomizer));
                    randomizer.zeroize();
                    let inner = result.map_err(|_| Unspecified)?;
                    Ok(Signature { inner })
                }
            }

            /// SLH-DSA verification key.
            #[derive(Clone, Debug)]
            pub struct VerifyingKey {
                inner: slh_dsa::VerifyingKey<$parameter>,
            }

            impl VerifyingKey {
                /// Parses an encoded verification key.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
                    let inner = slh_dsa::VerifyingKey::<$parameter>::try_from(bytes)
                        .map_err(|_| Unspecified)?;
                    Ok(Self { inner })
                }

                /// Serializes this verification key.
                pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
                    let encoded = self.inner.to_bytes();
                    let mut bytes = [0u8; PUBLIC_KEY_BYTES];
                    bytes.copy_from_slice(encoded.as_slice());
                    bytes
                }

                /// Verifies `signature` over `message`.
                pub fn verify(
                    &self,
                    message: &[u8],
                    signature: &Signature,
                ) -> Result<(), Unspecified> {
                    self.verify_with_context(message, &[], signature)
                }

                /// Verifies `signature` over `message` using a context string.
                pub fn verify_with_context(
                    &self,
                    message: &[u8],
                    context: &[u8],
                    signature: &Signature,
                ) -> Result<(), Unspecified> {
                    self.inner
                        .try_verify_with_context(message, context, &signature.inner)
                        .map_err(|_| Unspecified)
                }
            }

            /// SLH-DSA signature.
            #[derive(Clone)]
            pub struct Signature {
                inner: slh_dsa::Signature<$parameter>,
            }

            impl core::fmt::Debug for Signature {
                fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.debug_struct("Signature").finish_non_exhaustive()
                }
            }

            impl Signature {
                /// Parses an encoded signature, rejecting malformed encodings.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
                    let inner = slh_dsa::Signature::<$parameter>::try_from(bytes)
                        .map_err(|_| Unspecified)?;
                    Ok(Self { inner })
                }

                /// Serializes this signature.
                pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTES] {
                    let encoded = self.inner.to_bytes();
                    let mut bytes = [0u8; SIGNATURE_BYTES];
                    bytes.copy_from_slice(encoded.as_slice());
                    bytes
                }
            }
        }
    };
}

define_slh_dsa!(slh_dsa_sha2_128s, slh_dsa::Sha2_128s, 16, 7856);
define_slh_dsa!(slh_dsa_sha2_128f, slh_dsa::Sha2_128f, 16, 17088);
define_slh_dsa!(slh_dsa_sha2_192s, slh_dsa::Sha2_192s, 24, 16224);
define_slh_dsa!(slh_dsa_sha2_192f, slh_dsa::Sha2_192f, 24, 35664);
define_slh_dsa!(slh_dsa_sha2_256s, slh_dsa::Sha2_256s, 32, 29792);
define_slh_dsa!(slh_dsa_sha2_256f, slh_dsa::Sha2_256f, 32, 49856);

define_slh_dsa!(slh_dsa_shake_128s, slh_dsa::Shake128s, 16, 7856);
define_slh_dsa!(slh_dsa_shake_128f, slh_dsa::Shake128f, 16, 17088);
define_slh_dsa!(slh_dsa_shake_192s, slh_dsa::Shake192s, 24, 16224);
define_slh_dsa!(slh_dsa_shake_192f, slh_dsa::Shake192f, 24, 35664);
define_slh_dsa!(slh_dsa_shake_256s, slh_dsa::Shake256s, 32, 29792);
define_slh_dsa!(slh_dsa_shake_256f, slh_dsa::Shake256f, 32, 49856);
