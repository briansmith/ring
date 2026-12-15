// Copyright 2026 The *ring* project authors.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.

//! Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).

mod internal;

use crate::{error::Unspecified, rand};
use zeroize::Zeroize;

/// ML-KEM-768 encapsulation key size in bytes.
pub const ENCAPSULATION_KEY_BYTES: usize = 1184;
/// ML-KEM-768 ciphertext size in bytes.
pub const CIPHERTEXT_BYTES: usize = 1088;
/// ML-KEM shared secret size in bytes.
pub const SHARED_SECRET_BYTES: usize = 32;
/// ML-KEM seed size in bytes.
pub const SEED_BYTES: usize = 64;

#[derive(Clone)]
struct KemEncapsulationKey<const K: usize, const PUBLIC_KEY_BYTES: usize> {
    encoded: [u8; PUBLIC_KEY_BYTES],
}

impl<const K: usize, const PUBLIC_KEY_BYTES: usize> KemEncapsulationKey<K, PUBLIC_KEY_BYTES> {
    fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(Unspecified);
        }
        let mut encoded = [0; PUBLIC_KEY_BYTES];
        encoded.copy_from_slice(bytes);
        let canonical = encoded[..K * 384].chunks_exact(3).all(|chunk| {
            let first = chunk[0] as u16 | (((chunk[1] & 0x0f) as u16) << 8);
            let second = (chunk[1] >> 4) as u16 | ((chunk[2] as u16) << 4);
            first < 3329 && second < 3329
        });
        if !canonical {
            encoded.zeroize();
            return Err(Unspecified);
        }
        Ok(Self { encoded })
    }

    fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.encoded
    }

    fn encapsulate(
        &self,
        message: &[u8; SHARED_SECRET_BYTES],
        ciphertext: &mut [u8],
    ) -> [u8; SHARED_SECRET_BYTES] {
        internal::encapsulate(&self.encoded, message, K, ciphertext)
    }
}

#[derive(Clone)]
struct KemDecapsulationKey<const K: usize, const PUBLIC_KEY_BYTES: usize> {
    seed: [u8; SEED_BYTES],
    encapsulation_key: KemEncapsulationKey<K, PUBLIC_KEY_BYTES>,
}

impl<const K: usize, const PUBLIC_KEY_BYTES: usize> KemDecapsulationKey<K, PUBLIC_KEY_BYTES> {
    fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let mut encoded = [0; PUBLIC_KEY_BYTES];
        internal::keygen(seed, K, &mut encoded);
        Self {
            seed: *seed,
            encapsulation_key: KemEncapsulationKey { encoded },
        }
    }

    fn to_seed(&self) -> [u8; SEED_BYTES] {
        self.seed
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> [u8; SHARED_SECRET_BYTES] {
        internal::decapsulate(&self.seed, ciphertext, K)
    }
}

impl<const K: usize, const PUBLIC_KEY_BYTES: usize> Drop
    for KemDecapsulationKey<K, PUBLIC_KEY_BYTES>
{
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

macro_rules! define_ml_kem_api {
    (
        $module:ident, $k:literal, $public_key_bytes:literal, $ciphertext_bytes:literal,
        $description:literal
    ) => {
        #[doc = concat!("API for ", $description, ".")]
        pub mod $module {
            use super::*;

            /// Encoded encapsulation key size in bytes.
            pub const ENCAPSULATION_KEY_BYTES: usize = $public_key_bytes;
            /// Encoded ciphertext size in bytes.
            pub const CIPHERTEXT_BYTES: usize = $ciphertext_bytes;
            /// Shared secret size in bytes.
            pub const SHARED_SECRET_BYTES: usize = super::SHARED_SECRET_BYTES;
            /// ML-KEM seed size in bytes.
            pub const SEED_BYTES: usize = super::SEED_BYTES;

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
                inner: KemDecapsulationKey<$k, $public_key_bytes>,
            }

            impl core::fmt::Debug for DecapsulationKey {
                fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.debug_struct("DecapsulationKey").finish_non_exhaustive()
                }
            }

            impl DecapsulationKey {
                /// Generates a key pair using `rng`.
                pub fn generate(rng: &dyn rand::SecureRandom) -> Result<KeyPair, Unspecified> {
                    let mut seed = [0; SEED_BYTES];
                    let result = rng.fill(&mut seed).map(|()| Self::from_seed(&seed));
                    seed.zeroize();
                    result
                }

                /// Initializes a key pair deterministically from a 64-byte seed.
                pub fn from_seed(seed: &[u8; SEED_BYTES]) -> KeyPair {
                    let inner = KemDecapsulationKey::from_seed(seed);
                    let encapsulation_key = EncapsulationKey {
                        inner: inner.encapsulation_key.clone(),
                    };
                    KeyPair {
                        decapsulation_key: Self { inner },
                        encapsulation_key,
                    }
                }

                /// Serializes the key as its compact 64-byte seed.
                pub fn to_seed(&self) -> Result<[u8; SEED_BYTES], Unspecified> {
                    Ok(self.inner.to_seed())
                }

                /// Decapsulates a ciphertext to the 32-byte shared secret.
                pub fn decapsulate(&self, ciphertext: &Ciphertext) -> [u8; SHARED_SECRET_BYTES] {
                    self.inner.decapsulate(&ciphertext.0)
                }
            }

            /// An ML-KEM encapsulation key.
            #[derive(Clone)]
            pub struct EncapsulationKey {
                inner: KemEncapsulationKey<$k, $public_key_bytes>,
            }

            impl core::fmt::Debug for EncapsulationKey {
                fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.debug_struct("EncapsulationKey").finish_non_exhaustive()
                }
            }

            impl EncapsulationKey {
                /// Parses an encoded encapsulation key.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
                    Ok(Self {
                        inner: KemEncapsulationKey::from_bytes(bytes)?,
                    })
                }

                /// Serializes this encapsulation key.
                pub fn to_bytes(&self) -> [u8; ENCAPSULATION_KEY_BYTES] {
                    self.inner.to_bytes()
                }

                /// Encapsulates a fresh shared secret using `rng`.
                pub fn encapsulate(
                    &self,
                    rng: &dyn rand::SecureRandom,
                ) -> Result<(Ciphertext, [u8; SHARED_SECRET_BYTES]), Unspecified> {
                    let mut message = [0; SHARED_SECRET_BYTES];
                    if let Err(error) = rng.fill(&mut message) {
                        message.zeroize();
                        return Err(error);
                    }
                    let mut encoded = [0; CIPHERTEXT_BYTES];
                    let secret = self.inner.encapsulate(&message, &mut encoded);
                    message.zeroize();
                    Ok((Ciphertext(encoded), secret))
                }

                /// Encapsulates deterministically for known-answer and interoperability tests.
                ///
                /// Enabled by the `ml-kem-test-vectors` feature. Use
                /// [`EncapsulationKey::encapsulate`] outside tests.
                #[cfg(feature = "ml-kem-test-vectors")]
                pub fn encapsulate_deterministic(
                    &self,
                    message: &[u8; SHARED_SECRET_BYTES],
                ) -> (Ciphertext, [u8; SHARED_SECRET_BYTES]) {
                    let mut encoded = [0; CIPHERTEXT_BYTES];
                    let secret = self.inner.encapsulate(message, &mut encoded);
                    (Ciphertext(encoded), secret)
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
                    let mut encoded = [0; CIPHERTEXT_BYTES];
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

define_ml_kem_api!(ml_kem_512, 2, 800, 768, "ML-KEM-512");
define_ml_kem_api!(ml_kem_1024, 4, 1568, 1568, "ML-KEM-1024");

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
    inner: KemDecapsulationKey<3, ENCAPSULATION_KEY_BYTES>,
}

impl core::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.debug_struct("DecapsulationKey").finish_non_exhaustive()
    }
}

impl DecapsulationKey {
    /// Generates a key pair using `rng`.
    pub fn generate(rng: &dyn rand::SecureRandom) -> Result<KeyPair, Unspecified> {
        let mut seed = [0; SEED_BYTES];
        let result = rng.fill(&mut seed).and_then(|()| Self::from_seed(&seed));
        seed.zeroize();
        result
    }

    /// Initializes a key pair deterministically from a 64-byte seed.
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Result<KeyPair, Unspecified> {
        let inner = KemDecapsulationKey::from_seed(seed);
        let encapsulation_key = EncapsulationKey {
            inner: inner.encapsulation_key.clone(),
        };
        Ok(KeyPair {
            decapsulation_key: Self { inner },
            encapsulation_key,
        })
    }

    /// Serializes the key as its compact 64-byte seed.
    pub fn to_seed(&self) -> Result<[u8; SEED_BYTES], Unspecified> {
        Ok(self.inner.to_seed())
    }

    /// Decapsulates a ciphertext to the 32-byte shared secret.
    pub fn decapsulate(&self, ciphertext: &Ciphertext) -> [u8; SHARED_SECRET_BYTES] {
        self.inner.decapsulate(&ciphertext.0)
    }
}

/// An ML-KEM-768 encapsulation key.
#[derive(Clone)]
pub struct EncapsulationKey {
    inner: KemEncapsulationKey<3, ENCAPSULATION_KEY_BYTES>,
}

impl core::fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.debug_struct("EncapsulationKey").finish_non_exhaustive()
    }
}

impl EncapsulationKey {
    /// Parses an encoded 1184-byte ML-KEM-768 encapsulation key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Unspecified> {
        Ok(Self {
            inner: KemEncapsulationKey::from_bytes(bytes)?,
        })
    }

    /// Serializes this encapsulation key to 1184 bytes.
    pub fn to_bytes(&self) -> [u8; ENCAPSULATION_KEY_BYTES] {
        self.inner.to_bytes()
    }

    /// Encapsulates a fresh shared secret using `rng`.
    pub fn encapsulate(
        &self,
        rng: &dyn rand::SecureRandom,
    ) -> Result<(Ciphertext, [u8; SHARED_SECRET_BYTES]), Unspecified> {
        let mut message = [0; SHARED_SECRET_BYTES];
        if let Err(error) = rng.fill(&mut message) {
            message.zeroize();
            return Err(error);
        }
        let mut encoded = [0; CIPHERTEXT_BYTES];
        let secret = self.inner.encapsulate(&message, &mut encoded);
        message.zeroize();
        Ok((Ciphertext(encoded), secret))
    }

    /// Encapsulates deterministically for known-answer and interoperability tests.
    ///
    /// Enabled by the `ml-kem-test-vectors` feature. Use
    /// [`EncapsulationKey::encapsulate`] outside tests.
    #[cfg(feature = "ml-kem-test-vectors")]
    pub fn encapsulate_deterministic(
        &self,
        message: &[u8; SHARED_SECRET_BYTES],
    ) -> (Ciphertext, [u8; SHARED_SECRET_BYTES]) {
        let mut encoded = [0; CIPHERTEXT_BYTES];
        let secret = self.inner.encapsulate(message, &mut encoded);
        (Ciphertext(encoded), secret)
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
        let mut encoded = [0; CIPHERTEXT_BYTES];
        encoded.copy_from_slice(bytes);
        Ok(Self(encoded))
    }

    /// Serializes this ciphertext.
    pub fn as_bytes(&self) -> &[u8; CIPHERTEXT_BYTES] {
        &self.0
    }
}
