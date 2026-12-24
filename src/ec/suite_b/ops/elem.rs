// Copyright 2017 Brian Smith.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
// SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
// OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
// CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

use crate::ec::{p256::NUM_LIMBS as P256_NUM_LIMBS, p384::NUM_LIMBS as P384_NUM_LIMBS};
#[allow(unused_imports)]
use crate::polyfill::prelude::*;
use crate::{
    arithmetic::{
        limbs_from_hex,
        montgomery::{Encoding, ProductEncoding, Unencoded},
    },
    cpu,
    limb::{LeakyLimb, Limb},
};
use core::marker::PhantomData;

pub type Limbs = [Limb; NumLimbs::MAX];

/// `f(a, b)`.
pub type BinaryOp = fn(a: &Limbs, b: &Limbs, cpu: cpu::Features) -> Limbs;

/// `f(a)`.
pub type UnaryOp = fn(a: &Limbs, cpu: cpu::Features) -> Limbs;

// Returns the first `N` limbs of `a`.
#[inline(always)]
pub fn prefix<const N: usize, const M: usize>(a: &[Limb; M]) -> &[Limb; N] {
    const { assert!(N <= M) };
    // `a` has `M` limbs and `N <= M`, so it has a first chunk of `N` limbs.
    a.first_chunk().unwrap_or_else(|| unreachable!())
}

// Returns the first `N` limbs of `a`.
#[inline(always)]
pub fn prefix_mut<const N: usize, const M: usize>(a: &mut [Limb; M]) -> &mut [Limb; N] {
    const { assert!(N <= M) };
    // `a` has `M` limbs and `N <= M`, so it has a first chunk of `N` limbs.
    a.first_chunk_mut().unwrap_or_else(|| unreachable!())
}

// Returns the first `K * N` limbs of `a` as `K` chunks of `N` limbs.
#[inline(always)]
pub fn prefix_chunks<const N: usize, const K: usize, const M: usize>(
    a: &[Limb; M],
) -> &[[Limb; N]; K] {
    const { assert!(N != 0) };
    const { assert!(K <= M / N) };
    let (chunks, _) = a.as_chunks::<N>();
    // `chunks` has `M / N` chunks and `K <= M / N`, so it has a first `K` chunks.
    chunks.first_chunk().unwrap_or_else(|| unreachable!())
}

// Returns the first `K * N` limbs of `a` as `K` chunks of `N` limbs.
#[inline(always)]
pub fn prefix_chunks_mut<const N: usize, const K: usize, const M: usize>(
    a: &mut [Limb; M],
) -> &mut [[Limb; N]; K] {
    const { assert!(N != 0) };
    const { assert!(K <= M / N) };
    let (chunks, _) = a.as_chunks_mut::<N>();
    // `chunks` has `M / N` chunks and `K <= M / N`, so it has a first `K` chunks.
    chunks.first_chunk_mut().unwrap_or_else(|| unreachable!())
}

#[derive(Clone, Copy)]
pub(super) enum NumLimbs {
    P256,
    P384,
}

impl NumLimbs {
    pub(super) const MAX: usize = Self::P384.into();

    pub(super) const fn into(self) -> usize {
        match self {
            NumLimbs::P256 => P256_NUM_LIMBS,
            NumLimbs::P384 => P384_NUM_LIMBS,
        }
    }
}

/// Elements of ℤ/mℤ for some modulus *m*. Elements are always fully reduced
/// with respect to *m*; i.e. the 0 <= x < m for every value x.
#[derive(Clone, Copy)]
pub struct Elem<M, E: Encoding> {
    // XXX: pub
    pub(super) limbs: [Limb; NumLimbs::MAX],

    /// The modulus *m* for the ring ℤ/mℤ for which this element is a value.
    pub(super) m: PhantomData<M>,

    /// The number of Montgomery factors that need to be canceled out from
    /// `value` to get the actual value.
    pub(super) encoding: PhantomData<E>,
}

pub struct PublicElem<M, E: Encoding> {
    pub(super) limbs: [LeakyLimb; NumLimbs::MAX],
    pub(super) m: PhantomData<M>,
    pub(super) encoding: PhantomData<E>,
}

impl<M, E: Encoding> From<&PublicElem<M, E>> for Elem<M, E> {
    fn from(value: &PublicElem<M, E>) -> Self {
        Self {
            limbs: core::array::from_fn(|i| Limb::from(value.limbs[i])),
            m: value.m,
            encoding: value.encoding,
        }
    }
}

impl<M, E: Encoding> Elem<M, E> {
    // There's no need to convert `value` to the Montgomery domain since
    // 0 * R**2 (mod m) == 0, so neither the modulus nor the encoding are needed
    // as inputs for constructing a zero-valued element.
    pub fn zero() -> Self {
        Self {
            limbs: [0; NumLimbs::MAX],
            m: PhantomData,
            encoding: PhantomData,
        }
    }
}

impl<M> Elem<M, Unencoded> {
    pub fn one() -> Self {
        let mut r = Self::zero();
        r.limbs[0] = 1;
        r
    }
}

impl<M, E: Encoding> PublicElem<M, E> {
    pub const fn from_hex(hex: &str) -> Self {
        Self {
            limbs: limbs_from_hex(hex),
            m: PhantomData,
            encoding: PhantomData,
        }
    }
}

#[inline]
pub fn mul_mont<M, EA: Encoding, EB: Encoding>(
    f: BinaryOp,
    a: &Elem<M, EA>,
    b: &Elem<M, EB>,
    cpu: cpu::Features,
) -> Elem<M, <(EA, EB) as ProductEncoding>::Output>
where
    (EA, EB): ProductEncoding,
{
    Elem {
        limbs: f(&a.limbs, &b.limbs, cpu),
        m: PhantomData,
        encoding: PhantomData,
    }
}
