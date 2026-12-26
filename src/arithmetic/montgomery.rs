// Copyright 2017-2025 Brian Smith.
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

#[allow(unused_imports)]
use crate::polyfill::prelude::*;

use super::LimbSliceError;
#[allow(unused_imports)]
use super::MIN_LIMBS;
pub use super::n0::N0;
use crate::{
    error::LenMismatchError,
    limb::Limb,
    polyfill::{
        StartMutPtr,
        slice::Uninit,
        slice::{AliasSrc, AliasingSlices},
    },
};

use cfg_if::cfg_if;

// Indicates that the element is not encoded; there is no *R* factor
// that needs to be canceled out.
#[derive(Copy, Clone)]
pub enum Unencoded {}

// Indicates that the element is encoded; the value has one *R*
// factor that needs to be canceled out.
#[derive(Copy, Clone)]
pub enum R {}

// Indicates the element is encoded three times; the value has three
// *R* factors that need to be canceled out.
#[allow(clippy::upper_case_acronyms)]
#[derive(Copy, Clone)]
pub enum RRR {}

// Indicates the element is encoded twice; the value has two *R*
// factors that need to be canceled out.
#[derive(Copy, Clone)]
pub enum RR {}

// Indicates the element is inversely encoded; the value has one
// 1/*R* factor that needs to be canceled out.
#[derive(Copy, Clone)]
pub enum RInverse {}

pub trait Encoding {}

impl Encoding for RRR {}
impl Encoding for RR {}
impl Encoding for R {}
impl Encoding for Unencoded {}
impl Encoding for RInverse {}

/// The encoding of the result of a reduction.
pub trait ReductionEncoding {
    type Output: Encoding;
}

impl ReductionEncoding for RRR {
    type Output = RR;
}

impl ReductionEncoding for RR {
    type Output = R;
}
impl ReductionEncoding for R {
    type Output = Unencoded;
}
impl ReductionEncoding for Unencoded {
    type Output = RInverse;
}

/// The encoding of the result of a multiplication.
pub trait ProductEncoding {
    type Output: Encoding;
}

impl<E: ReductionEncoding> ProductEncoding for (Unencoded, E) {
    type Output = E::Output;
}

impl<E: Encoding> ProductEncoding for (R, E) {
    type Output = E;
}

impl ProductEncoding for (RR, RR) {
    type Output = RRR;
}

impl<E: ReductionEncoding> ProductEncoding for (RInverse, E)
where
    E::Output: ReductionEncoding,
{
    type Output = <<E as ReductionEncoding>::Output as ReductionEncoding>::Output;
}

// XXX: Rust doesn't allow overlapping impls,
// TODO (if/when Rust allows it):
// impl<E1, E2: ReductionEncoding> ProductEncoding for
//         (E1, E2) {
//     type Output = <(E2, E1) as ProductEncoding>::Output;
// }
impl ProductEncoding for (RR, Unencoded) {
    type Output = <(Unencoded, RR) as ProductEncoding>::Output;
}
impl ProductEncoding for (RR, RInverse) {
    type Output = <(RInverse, RR) as ProductEncoding>::Output;
}

impl ProductEncoding for (RRR, RInverse) {
    type Output = <(RInverse, RRR) as ProductEncoding>::Output;
}

cfg_if! {
    if #[cfg(all(target_arch = "arm", target_endian = "little"))] {
        /// The CPU feature that multiplication and squaring dispatch on.
        pub(crate) type Cpu = crate::cpu::arm::Neon;
    } else if #[cfg(target_arch = "x86")] {
        /// The CPU feature that multiplication and squaring dispatch on.
        pub(crate) type Cpu = crate::cpu::intel::Sse2;
    } else if #[cfg(target_arch = "x86_64")] {
        use crate::cpu::intel::{Adx, Bmi1, Bmi2};
        /// The CPU features that multiplication and squaring dispatch on. Only
        /// some of the functions for exponentiation use BMI1, but every CPU
        /// that has ADX has it, so all of them dispatch on the same thing.
        pub(crate) type Cpu = (Adx, Bmi1, Bmi2);
    } else {
        /// Multiplication and squaring don't dispatch on any CPU feature.
        pub(crate) type Cpu = core::convert::Infallible;
    }
}

/// A modulus, together with the values that Montgomery multiplication modulo it
/// uses.
#[derive(Clone, Copy)]
pub(super) struct Modulus<'a> {
    pub(super) n: &'a [Limb],
    pub(super) n0: N0<'a>,
    pub(super) cpu: Option<Cpu>,
}

impl Modulus<'_> {
    /// r = a * b / R (mod n).
    #[inline(always)]
    pub fn mul_mont<'o>(
        self,
        in_out: impl AliasingSlices<'o, Limb, 2>,
    ) -> Result<&'o mut [Limb], LimbSliceError> {
        let Self { n, n0, cpu } = self;
        #[allow(dead_code)]
        const MOD_FALLBACK: usize = 1; // No restriction.
        cfg_if! {
            if #[cfg(all(target_arch = "aarch64", target_endian = "little"))] {
                let _: Option<Cpu> = cpu;
                super::limbs::aarch64::mul_mont(in_out, n, n0)
            } else if #[cfg(all(target_arch = "arm", target_endian = "little"))] {
                const MIN_8X: usize = 8;
                const MOD_8X: usize = 8;
                if n.len() >= MIN_8X && n.len() % MOD_8X == 0 {
                    use crate::cpu::arm::Neon;
                    if let Some(cpu) = cpu {
                        return bn_mul_mont_ffi!(in_out, n, n0, cpu, unsafe {
                            (MIN_8X, MOD_8X, Neon) => bn_mul8x_mont_neon
                        });
                    }
                }
                // The ARM version of `bn_mul_mont_nohw` has a minimum of 2.
                const _MIN_LIMBS_AT_LEAST_2: () = assert!(MIN_LIMBS >= 2);
                bn_mul_mont_ffi!(in_out, n, n0, (), unsafe {
                    (MIN_LIMBS, MOD_FALLBACK, ()) => bn_mul_mont_nohw
                })
            } else if #[cfg(target_arch = "x86")] {
                use crate::cpu::intel::Sse2;
                // The X86 implementation of `bn_mul_mont_sse2` has a minimum of 4.
                const _MIN_LIMBS_AT_LEAST_4: () = assert!(MIN_LIMBS >= 4);
                if let Some(cpu) = cpu {
                    bn_mul_mont_ffi!(in_out, n, n0, cpu, unsafe {
                        (MIN_LIMBS, MOD_FALLBACK, Sse2) => bn_mul_mont_sse2
                    })
                } else {
                    super::limbs::fallback::mont::limbs_mul_mont(in_out, n, n0)
                }
            } else if #[cfg(target_arch = "x86_64")] {
                use super::limbs::x86_64;
                if n.len() >= x86_64::mont::MIN_4X {
                    if let (n, []) = n.as_chunks() {
                        return x86_64::mont::mul_mont5_4x(in_out, n, n0, cpu);
                    }
                }
                bn_mul_mont_ffi!(in_out, n, n0, (), unsafe {
                    (MIN_LIMBS, MOD_FALLBACK, ()) => bn_mul_mont_sse2
                })
            } else {
                let _: Option<Cpu> = cpu;
                super::limbs::fallback::mont::limbs_mul_mont(in_out, n, n0)
            }
        }
    }

    /// r = a**2 / R (mod n).
    #[inline]
    pub fn sqr_mont<'o, InOut>(self, in_out: InOut) -> Result<&'o mut [Limb], LimbSliceError>
    where
        InOut: AliasingSlices<'o, Limb, 1> + AliasSrc<0>,
        <InOut as AliasSrc<0>>::Output: AliasingSlices<'o, Limb, 2>,
    {
        #[cfg(any(
            all(target_arch = "aarch64", target_endian = "little"),
            target_arch = "x86_64"
        ))]
        let Self { n, n0, .. } = self;

        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            use super::limbs::aarch64;
            if let (n, []) = n.as_chunks() {
                return aarch64::sqr_mont5(in_out, n, n0);
            }
        }

        #[cfg(target_arch = "x86_64")]
        {
            use super::limbs::x86_64;
            if let (n, []) = n.as_chunks() {
                return x86_64::mont::sqr_mont5(in_out, n, n0, self.cpu);
            }
        }

        self.mul_mont(in_out.alias_src())
    }
}

// `bigint` needs then when the `alloc` feature is enabled. `bn_mul_mont` above needs this when
// we are using the platforms for which we don't have `bn_mul_mont` in assembly.
pub(super) fn limbs_from_mont_in_place<'o>(
    mut r: Uninit<'o, Limb>,
    tmp: &mut [Limb],
    m: &[Limb],
    n0: N0<'_>,
) -> Result<&'o mut [Limb], LenMismatchError> {
    use crate::{bssl, c};
    prefixed_extern! {
        unsafe fn bn_from_montgomery_in_place(
            r: *mut Limb,
            num_r: c::size_t,
            a: *mut Limb,
            num_a: c::size_t,
            n: *const Limb,
            num_n: c::size_t,
            n0: N0<'_>,
        ) -> bssl::Result;
    }
    let r_len = r.len();
    let tmp_len = tmp.len();
    let tmp = tmp.as_mut_ptr();
    Result::from(unsafe {
        bn_from_montgomery_in_place(
            r.start_mut_ptr(),
            r_len,
            tmp,
            tmp_len,
            m.as_ptr(),
            m.len(),
            n0,
        )
    })
    .map_err(|_| LenMismatchError::new(r_len))?;
    Ok(unsafe { r.assume_init() })
}

/// A modulus that is known at compile time, with its `n0`.
pub(crate) struct ConstModulus<const N: usize> {
    n: [Limb; N],
    n0: super::limbs::n0::Limbs,
}

impl<const N: usize> ConstModulus<N> {
    /// Returns `None` if `n` is even. Use this in a `static` initializer so that
    /// that is checked, and `n0` is computed, at compile time.
    pub const fn new(n: [Limb; N]) -> Option<Self> {
        const {
            assert!(N >= MIN_LIMBS);
            assert!(N <= super::MAX_LIMBS);
            assert!(MIN_LIMBS >= super::limbs::n0::LIMBS_USED);
        }
        let Some((n_lo, _)) = n.split_first_chunk() else {
            // Unreachable because `n` has at least `MIN_LIMBS` limbs.
            unreachable!()
        };
        if n_lo[0] % 2 == 0 {
            return None;
        }
        let n0 = super::limbs::n0::n0_assuming_odd(n_lo);
        Some(Self { n, n0 })
    }

    /// r = a * b / R (mod n).
    #[inline]
    pub fn mul_mont<'r>(
        &self,
        r: crate::polyfill::uninit::Uninit<'r, [Limb; N]>,
        a: &[Limb; N],
        b: &[Limb; N],
        cpu: Option<Cpu>,
    ) -> &'r mut [Limb; N] {
        Self::array(
            self.as_modulus(cpu)
                .mul_mont((r.into(), a.as_slice(), b.as_slice())),
        )
    }

    /// r = a**2 / R (mod n).
    #[inline]
    pub fn sqr_mont<'r>(
        &self,
        r: crate::polyfill::uninit::Uninit<'r, [Limb; N]>,
        a: &[Limb; N],
        cpu: Option<Cpu>,
    ) -> &'r mut [Limb; N] {
        Self::array(self.as_modulus(cpu).sqr_mont((r.into(), a.as_slice())))
    }

    /// a = a**2 / R (mod n).
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    #[inline]
    pub fn sqr_mont_in_place(&self, a: &mut [Limb; N], cpu: Option<Cpu>) {
        let _: &mut [Limb; N] = Self::array(self.as_modulus(cpu).sqr_mont(a.as_mut_slice()));
    }

    #[inline]
    fn as_modulus(&self, cpu: Option<Cpu>) -> Modulus<'_> {
        Modulus {
            n: &self.n,
            n0: N0::from_limbs_unchecked_less_safe(&self.n0),
            cpu,
        }
    }

    #[inline]
    fn array(r: Result<&mut [Limb], LimbSliceError>) -> &mut [Limb; N] {
        match r.map(<&mut [Limb; N]>::try_from) {
            Ok(Ok(r)) => r,
            // Unreachable because the modulus, the inputs, and the result all
            // have `N` limbs, and the constructor checked at compile time that
            // `N` is in the range that every implementation supports.
            Ok(Err(_)) | Err(_) => unreachable!(),
        }
    }
}
