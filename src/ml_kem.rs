// Copyright 2026 The *ring* project authors.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.

//! Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).

use crate::{error::Unspecified, rand};

use ml_kem::{
    B32, EncapsulationKey768, MlKem768, Seed,
    kem::{Decapsulate, FromSeed, KeyExport, TryKeyInit},
};
use zeroize::Zeroize;

/// ML-KEM-768 encapsulation key size in bytes.
pub const ENCAPSULATION_KEY_BYTES: usize = 1184;
/// ML-KEM-768 ciphertext size in bytes.
pub const CIPHERTEXT_BYTES: usize = 1088;
/// ML-KEM-768 shared secret size in bytes.
pub const SHARED_SECRET_BYTES: usize = 32;
/// ML-KEM seed size in bytes.
pub const SEED_BYTES: usize = 64;

/// ML-KEM-768 key pair.
#[derive(Debug)]
pub struct KeyPair {
    decapsulation_key: DecapsulationKey,
    encapsulation_key: EncapsulationKey,
}

impl KeyPair {
    /// Returns the private (decapsulation) key.
    pub fn decapsulation_key(&self) -> &DecapsulationKey {
        &self.decapsulation_key
    }

    /// Returns the public (encapsulation) key.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.encapsulation_key
    }
}

/// An ML-KEM-768 decapsulation key.
#[derive(Clone)]
pub struct DecapsulationKey {
    inner: ml_kem::DecapsulationKey768,
}

impl core::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.debug_struct("DecapsulationKey").finish_non_exhaustive()
    }
}

impl DecapsulationKey {
    /// Generates a key pair using `rng`.
    pub fn generate(rng: &dyn rand::SecureRandom) -> Result<KeyPair, Unspecified> {
        let mut seed = [0u8; SEED_BYTES];
        let result = rng.fill(&mut seed).and_then(|_| Self::from_seed(&seed));
        seed.zeroize();
        result
    }

    /// Initializes a key pair deterministically from a 64-byte seed.
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Result<KeyPair, Unspecified> {
        let mut seed_copy: Seed = (*seed).into();
        let (dk, ek) = <MlKem768 as FromSeed>::from_seed(&seed_copy);
        seed_copy.zeroize();
        Ok(KeyPair {
            decapsulation_key: DecapsulationKey { inner: dk },
            encapsulation_key: EncapsulationKey { inner: ek },
        })
    }

    /// Serializes the key as its compact 64-byte seed.
    pub fn to_seed(&self) -> Result<[u8; SEED_BYTES], Unspecified> {
        let mut seed = self.inner.to_seed().ok_or(Unspecified)?;
        let mut out = [0u8; SEED_BYTES];
        out.copy_from_slice(seed.as_slice());
        seed.zeroize();
        Ok(out)
    }

    /// Decapsulates a ciphertext to the 32-byte shared secret.
    pub fn decapsulate(&self, ciphertext: &Ciphertext) -> [u8; SHARED_SECRET_BYTES] {
        let array = ml_kem::kem::Ciphertext::<MlKem768>::try_from(&ciphertext.0[..])
            .expect("ciphertext length is validated at construction");
        let mut shared = self.inner.decapsulate(&array);
        let mut out = [0u8; SHARED_SECRET_BYTES];
        out.copy_from_slice(shared.as_slice());
        shared.zeroize();
        out
    }
}

/// An ML-KEM-768 encapsulation key.
#[derive(Clone)]
pub struct EncapsulationKey {
    inner: EncapsulationKey768,
}

impl core::fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.debug_struct("EncapsulationKey").finish_non_exhaustive()
    }
}

impl EncapsulationKey {
    /// Parses an encoded 1184-byte ML-KEM-768 encapsulation key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
        if bytes.len() != ENCAPSULATION_KEY_BYTES {
            return Err(Unspecified);
        }
        let mut key = hybrid_array::Array::<u8, hybrid_array::sizes::U1184>::default();
        key.as_mut_slice().copy_from_slice(bytes);
        let inner = <EncapsulationKey768 as TryKeyInit>::new(&key).map_err(|_| Unspecified)?;
        Ok(Self { inner })
    }

    /// Serializes this encapsulation key to 1184 bytes.
    pub fn to_bytes(&self) -> [u8; ENCAPSULATION_KEY_BYTES] {
        let bytes = self.inner.to_bytes();
        let mut out = [0u8; ENCAPSULATION_KEY_BYTES];
        out.copy_from_slice(bytes.as_slice());
        out
    }

    /// Encapsulates a fresh shared secret using `rng`.
    pub fn encapsulate(
        &self,
        rng: &dyn rand::SecureRandom,
    ) -> Result<(Ciphertext, [u8; SHARED_SECRET_BYTES]), Unspecified> {
        let mut message = [0u8; SHARED_SECRET_BYTES];
        if let Err(error) = rng.fill(&mut message) {
            message.zeroize();
            return Err(error);
        }
        let mut message_array: B32 = message.into();
        message.zeroize();
        let (ciphertext, mut shared) = self.inner.encapsulate_deterministic(&message_array);
        message_array.zeroize();
        let mut ciphertext_bytes = [0u8; CIPHERTEXT_BYTES];
        ciphertext_bytes.copy_from_slice(ciphertext.as_slice());
        let mut shared_bytes = [0u8; SHARED_SECRET_BYTES];
        shared_bytes.copy_from_slice(shared.as_slice());
        shared.zeroize();
        Ok((Ciphertext(ciphertext_bytes), shared_bytes))
    }

    /// Encapsulates a shared secret deterministically from `message`.
    ///
    /// <div class="warning">
    /// This is a hazard-only API intended for known-answer tests and deterministic
    /// interoperability testing. The caller must provide a cryptographically
    /// unpredictable 32-byte message for normal use. Reusing or leaking `message`
    /// can catastrophically compromise encapsulation. Use [`EncapsulationKey::encapsulate`]
    /// with `ring::rand::SecureRandom` for normal operation.
    /// </div>
    #[doc(hidden)]
    #[cfg(feature = "ml-kem-test-vectors")]
    pub fn encapsulate_deterministic(
        &self,
        message: &[u8; SHARED_SECRET_BYTES],
    ) -> (Ciphertext, [u8; SHARED_SECRET_BYTES]) {
        let mut message_copy = *message;
        let mut message_array: B32 = message_copy.into();
        message_copy.zeroize();
        let (ciphertext, mut shared) = self.inner.encapsulate_deterministic(&message_array);
        message_array.zeroize();
        let mut ciphertext_bytes = [0u8; CIPHERTEXT_BYTES];
        ciphertext_bytes.copy_from_slice(ciphertext.as_slice());
        let mut shared_bytes = [0u8; SHARED_SECRET_BYTES];
        shared_bytes.copy_from_slice(shared.as_slice());
        shared.zeroize();
        (Ciphertext(ciphertext_bytes), shared_bytes)
    }
}

/// An ML-KEM-768 ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext([u8; CIPHERTEXT_BYTES]);

impl Ciphertext {
    /// Parses an encoded ML-KEM-768 ciphertext.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
        if bytes.len() != CIPHERTEXT_BYTES {
            return Err(Unspecified);
        }
        let mut out = [0u8; CIPHERTEXT_BYTES];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Serializes this ciphertext.
    pub fn as_bytes(&self) -> &[u8; CIPHERTEXT_BYTES] {
        &self.0
    }
}

macro_rules! define_ml_kem {
    ($module:ident, $kem:ty, $dk:ty, $ek:ty, $public_key_bytes:expr, $public_key_size:ty, $ciphertext_bytes:expr) => {
        /// API for the corresponding ML-KEM parameter set.
        pub mod $module {
            use super::*;

            /// Encoded encapsulation key size in bytes.
            pub const ENCAPSULATION_KEY_BYTES: usize = $public_key_bytes;
            /// Encoded ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = $ciphertext_bytes;
            /// Shared secret size in bytes.
            pub const SHARED_SECRET_BYTES: usize = 32;
            /// ML-KEM seed size in bytes.
            pub const SEED_BYTES: usize = 64;

            /// ML-KEM key pair.
            #[derive(Debug)]
            pub struct KeyPair {
                decapsulation_key: DecapsulationKey,
                encapsulation_key: EncapsulationKey,
            }

            impl KeyPair {
                /// Returns the private (decapsulation) key.
                pub fn decapsulation_key(&self) -> &DecapsulationKey {
                    &self.decapsulation_key
                }

                /// Returns the public (encapsulation) key.
                pub fn encapsulation_key(&self) -> &EncapsulationKey {
                    &self.encapsulation_key
                }
            }

            /// An ML-KEM decapsulation key.
            #[derive(Clone)]
            pub struct DecapsulationKey {
                inner: $dk,
            }

            impl core::fmt::Debug for DecapsulationKey {
                fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.debug_struct("DecapsulationKey").finish_non_exhaustive()
                }
            }

            impl DecapsulationKey {
                /// Generates a key pair using `rng`.
                pub fn generate(rng: &dyn rand::SecureRandom) -> Result<KeyPair, Unspecified> {
                    let mut seed = [0u8; SEED_BYTES];
                    if let Err(error) = rng.fill(&mut seed) {
                        seed.zeroize();
                        return Err(error);
                    }
                    let key_pair = Self::from_seed(&seed);
                    seed.zeroize();
                    Ok(key_pair)
                }

                /// Initializes a key pair deterministically from a 64-byte seed.
                pub fn from_seed(seed: &[u8; SEED_BYTES]) -> KeyPair {
                    let mut seed_copy: Seed = (*seed).into();
                    let (dk, ek) = <$kem as FromSeed>::from_seed(&seed_copy);
                    seed_copy.zeroize();
                    KeyPair {
                        decapsulation_key: DecapsulationKey { inner: dk },
                        encapsulation_key: EncapsulationKey { inner: ek },
                    }
                }

                /// Serializes the key as its compact 64-byte seed.
                pub fn to_seed(&self) -> Result<[u8; SEED_BYTES], Unspecified> {
                    let mut seed = self.inner.to_seed().ok_or(Unspecified)?;
                    let mut bytes = [0u8; SEED_BYTES];
                    bytes.copy_from_slice(seed.as_slice());
                    seed.zeroize();
                    Ok(bytes)
                }

                /// Decapsulates a ciphertext to the 32-byte shared secret.
                pub fn decapsulate(&self, ciphertext: &Ciphertext) -> [u8; SHARED_SECRET_BYTES] {
                    let array = ml_kem::kem::Ciphertext::<$kem>::try_from(&ciphertext.0[..])
                        .expect("ciphertext length is validated at construction");
                    let mut shared = self.inner.decapsulate(&array);
                    let mut bytes = [0u8; SHARED_SECRET_BYTES];
                    bytes.copy_from_slice(shared.as_slice());
                    shared.zeroize();
                    bytes
                }
            }

            /// An ML-KEM encapsulation key.
            #[derive(Clone)]
            pub struct EncapsulationKey {
                inner: $ek,
            }

            impl core::fmt::Debug for EncapsulationKey {
                fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.debug_struct("EncapsulationKey").finish_non_exhaustive()
                }
            }

            impl EncapsulationKey {
                /// Parses an encoded encapsulation key.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
                    if bytes.len() != ENCAPSULATION_KEY_BYTES {
                        return Err(Unspecified);
                    }
                    let mut key = hybrid_array::Array::<u8, $public_key_size>::default();
                    key.as_mut_slice().copy_from_slice(bytes);
                    let inner = <$ek as TryKeyInit>::new(&key).map_err(|_| Unspecified)?;
                    Ok(Self { inner })
                }

                /// Serializes this encapsulation key.
                pub fn to_bytes(&self) -> [u8; ENCAPSULATION_KEY_BYTES] {
                    let encoded = self.inner.to_bytes();
                    let mut bytes = [0u8; ENCAPSULATION_KEY_BYTES];
                    bytes.copy_from_slice(encoded.as_slice());
                    bytes
                }

                /// Encapsulates a fresh shared secret using `rng`.
                pub fn encapsulate(
                    &self,
                    rng: &dyn rand::SecureRandom,
                ) -> Result<(Ciphertext, [u8; SHARED_SECRET_BYTES]), Unspecified> {
                    let mut message = [0u8; SHARED_SECRET_BYTES];
                    if let Err(error) = rng.fill(&mut message) {
                        message.zeroize();
                        return Err(error);
                    }
                    let mut message_array: B32 = message.into();
                    message.zeroize();
                    let (ciphertext, mut shared) =
                        self.inner.encapsulate_deterministic(&message_array);
                    message_array.zeroize();
                    let mut ciphertext_bytes = [0u8; CIPHERTEXT_BYTES];
                    ciphertext_bytes.copy_from_slice(ciphertext.as_slice());
                    let mut shared_bytes = [0u8; SHARED_SECRET_BYTES];
                    shared_bytes.copy_from_slice(shared.as_slice());
                    shared.zeroize();
                    Ok((Ciphertext(ciphertext_bytes), shared_bytes))
                }

                /// Encapsulates deterministically from a 32-byte message.
                ///
                /// <div class="warning">
                /// This is intended only for known-answer and deterministic
                /// interoperability tests. Use `encapsulate` with `SecureRandom`
                /// for normal operation.
                /// </div>
                #[doc(hidden)]
                #[cfg(feature = "ml-kem-test-vectors")]
                pub fn encapsulate_deterministic(
                    &self,
                    message: &[u8; SHARED_SECRET_BYTES],
                ) -> (Ciphertext, [u8; SHARED_SECRET_BYTES]) {
                    let mut message_copy = *message;
                    let mut message_array: B32 = message_copy.into();
                    message_copy.zeroize();
                    let (ciphertext, mut shared) =
                        self.inner.encapsulate_deterministic(&message_array);
                    message_array.zeroize();
                    let mut ciphertext_bytes = [0u8; CIPHERTEXT_BYTES];
                    ciphertext_bytes.copy_from_slice(ciphertext.as_slice());
                    let mut shared_bytes = [0u8; SHARED_SECRET_BYTES];
                    shared_bytes.copy_from_slice(shared.as_slice());
                    shared.zeroize();
                    (Ciphertext(ciphertext_bytes), shared_bytes)
                }
            }

            /// An ML-KEM ciphertext.
            #[derive(Clone, Debug, PartialEq, Eq)]
            pub struct Ciphertext([u8; CIPHERTEXT_BYTES]);

            impl Ciphertext {
                /// Parses an encoded ciphertext.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
                    if bytes.len() != CIPHERTEXT_BYTES {
                        return Err(Unspecified);
                    }
                    let mut encoded = [0u8; CIPHERTEXT_BYTES];
                    encoded.copy_from_slice(bytes);
                    Ok(Self(encoded))
                }

                /// Returns the encoded ciphertext bytes.
                pub fn as_bytes(&self) -> &[u8; CIPHERTEXT_BYTES] {
                    &self.0
                }
            }
        }
    };
}

define_ml_kem!(
    ml_kem_512,
    ml_kem::MlKem512,
    ml_kem::DecapsulationKey512,
    ml_kem::EncapsulationKey512,
    800,
    hybrid_array::sizes::U800,
    768
);
define_ml_kem!(
    ml_kem_1024,
    ml_kem::MlKem1024,
    ml_kem::DecapsulationKey1024,
    ml_kem::EncapsulationKey1024,
    1568,
    hybrid_array::sizes::U1568,
    1568
);
