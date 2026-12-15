// Copyright 2026 The *ring* project authors.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.

//! Module-Lattice-Based Digital Signature Algorithm (ML-DSA), standardized in
//! NIST FIPS 204.
//!
//! The three parameter sets are available as [`ml_dsa_44`], [`ml_dsa_65`],
//! and [`ml_dsa_87`]. ML-DSA-65 is the recommended balance of security and
//! performance.

// This experimental implementation is not constant-time; keep it test-only.
#[cfg(test)]
mod internal;

use crate::{error::Unspecified, rand};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroize;

struct RingRng<'a>(&'a dyn rand::SecureRandom);

impl TryRng for RingRng<'_> {
    type Error = Unspecified;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.0.fill(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.0.fill(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill(dest)
    }
}

impl TryCryptoRng for RingRng<'_> {}

macro_rules! define_ml_dsa {
    ($module:ident, $parameter:ty, $public_key_bytes:expr, $signature_bytes:expr) => {
        /// API for the corresponding ML-DSA parameter set.
        pub mod $module {
            use super::*;
            use ml_dsa::{Keypair, Signature as BackendSignature, Verifier as _};

            /// Encoded public key size in bytes.
            pub const PUBLIC_KEY_BYTES: usize = $public_key_bytes;
            /// Encoded signature size in bytes.
            pub const SIGNATURE_BYTES: usize = $signature_bytes;
            /// Private key seed size in bytes.
            pub const SEED_BYTES: usize = 32;

            /// ML-DSA signing key.
            pub struct SigningKey {
                inner: ml_dsa::SigningKey<$parameter>,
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

                /// Initializes a signing key deterministically from a 32-byte seed.
                pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
                    let mut seed_copy: ml_dsa::Seed = (*seed).into();
                    let inner = ml_dsa::SigningKey::<$parameter>::from_seed(&seed_copy);
                    seed_copy.zeroize();
                    Self { inner }
                }

                /// Serializes the signing key as its 32-byte seed.
                pub fn to_seed(&self) -> [u8; SEED_BYTES] {
                    let mut seed = self.inner.to_seed();
                    let mut bytes = [0u8; SEED_BYTES];
                    bytes.copy_from_slice(seed.as_slice());
                    seed.zeroize();
                    bytes
                }

                /// Returns the public key corresponding to this signing key.
                pub fn verifying_key(&self) -> VerifyingKey {
                    VerifyingKey {
                        inner: self.inner.verifying_key(),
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
                /// The context must be at most 255 bytes long, as specified by FIPS 204.
                pub fn sign_with_context(
                    &self,
                    message: &[u8],
                    context: &[u8],
                    rng: &dyn rand::SecureRandom,
                ) -> Result<Signature, Unspecified> {
                    let mut adapter = RingRng(rng);
                    let signature = self
                        .inner
                        .expanded_key()
                        .sign_randomized(message, context, &mut adapter)
                        .map_err(|_| Unspecified)?;
                    Ok(Signature { inner: signature })
                }
            }

            /// ML-DSA verification key.
            #[derive(Clone, Debug)]
            pub struct VerifyingKey {
                inner: ml_dsa::VerifyingKey<$parameter>,
            }

            impl VerifyingKey {
                /// Parses an encoded verification key.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
                    let encoded = ml_dsa::EncodedVerifyingKey::<$parameter>::try_from(bytes)
                        .map_err(|_| Unspecified)?;
                    Ok(Self {
                        inner: ml_dsa::VerifyingKey::<$parameter>::decode(&encoded),
                    })
                }

                /// Serializes this verification key.
                pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
                    let encoded = self.inner.encode();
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
                    self.inner
                        .verify(message, &signature.inner)
                        .map_err(|_| Unspecified)
                }

                /// Verifies `signature` over `message` using a context string.
                pub fn verify_with_context(
                    &self,
                    message: &[u8],
                    context: &[u8],
                    signature: &Signature,
                ) -> Result<(), Unspecified> {
                    if self
                        .inner
                        .verify_with_context(message, context, &signature.inner)
                    {
                        Ok(())
                    } else {
                        Err(Unspecified)
                    }
                }
            }

            /// ML-DSA signature.
            #[derive(Clone)]
            pub struct Signature {
                inner: BackendSignature<$parameter>,
            }

            impl core::fmt::Debug for Signature {
                fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.debug_struct("Signature").finish_non_exhaustive()
                }
            }

            impl Signature {
                /// Parses an encoded signature, rejecting malformed encodings.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
                    let inner =
                        BackendSignature::<$parameter>::try_from(bytes).map_err(|_| Unspecified)?;
                    Ok(Self { inner })
                }

                /// Serializes this signature.
                pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTES] {
                    let encoded = self.inner.encode();
                    let mut bytes = [0u8; SIGNATURE_BYTES];
                    bytes.copy_from_slice(encoded.as_slice());
                    bytes
                }
            }
        }
    };
}

define_ml_dsa!(ml_dsa_44, ml_dsa::MlDsa44, 1312, 2420);
define_ml_dsa!(ml_dsa_65, ml_dsa::MlDsa65, 1952, 3309);
define_ml_dsa!(ml_dsa_87, ml_dsa::MlDsa87, 2592, 4627);
