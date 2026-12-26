// Copyright 2016-2023 Brian Smith.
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

//! Elements and scalars are fully reduced. Points are (X, Y, Z) in Jacobian
//! coordinates, Montgomery-encoded, with Z == 0 for the point at infinity.

use super::modulus::Modulus;
use crate::{
    bb::LeakyWord,
    limb::{LIMB_BITS, Limb},
    polyfill::uninit::Uninit,
};
use cfg_if::cfg_if;
use core::num::NonZero;

pub const NUM_LIMBS: usize = 256 / LIMB_BITS;
const _: () = assert!(NUM_LIMBS * LIMB_BITS == 256);

pub type Limbs = [Limb; NUM_LIMBS];

cfg_if! {
    if #[cfg(target_arch = "x86_64")] {
        // The "_adx" functions use MULX in addition to ADCX/ADOX. MULX is part
        // of BMI2, not ADX, so both are required.
        use crate::cpu::intel::{Adx, Avx2, Bmi2};
        type AdxBmi2 = (Adx, Bmi2);
        type CpuMul = AdxBmi2;
        type CpuSelect = Avx2;
    } else {
        use core::convert::Infallible;
        type CpuMul = Infallible;
        type CpuSelect = Infallible;
    }
}

pub type CpuPoint = (Option<CpuMul>, Option<CpuSelect>);

// The `flags` argument of the C point multiplication functions. They ignore it
// except on x86_64.
fn cpu_point_mul_flags((cpu_mul, cpu_select): CpuPoint) -> u32 {
    cfg_if! {
        if #[cfg(target_arch = "x86_64")] {
            // Keep in sync with `P256_FLAG_*` in p256-nistz.h.
            const ADX_BMI2: u32 = 1 << 0;
            const AVX2: u32 = 1 << 1;
            (if Option::<AdxBmi2>::is_some(&cpu_mul) { ADX_BMI2 } else { 0 })
                | (if Option::<Avx2>::is_some(&cpu_select) { AVX2 } else { 0 })
        } else {
            let _ = (cpu_mul, cpu_select);
            0
        }
    }
}

pub fn point_mul_base<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    g_scalar: &Limbs,
    cpu: CpuPoint,
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_mul_base(
            r: Uninit<[Limbs; 3]>,
            g_scalar: &Limbs,
            flags: u32,
        );
    }
    unsafe {
        p256_point_mul_base(r.reborrow_mut(), g_scalar, cpu_point_mul_flags(cpu));
        r.assume_init()
    }
}

pub fn point_mul<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    p_scalar: &Limbs,
    [p_x, p_y]: [&Limbs; 2],
    cpu: CpuPoint,
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_mul(
            r: Uninit<[Limbs; 3]>,
            p_scalar: &Limbs,
            p_x: &Limbs,
            p_y: &Limbs,
            flags: u32,
        );
    }
    unsafe {
        p256_point_mul(
            r.reborrow_mut(),
            p_scalar,
            p_x,
            p_y,
            cpu_point_mul_flags(cpu),
        );
        r.assume_init()
    }
}

pub fn point_mul_base_vartime<'r>(
    r: Uninit<'r, [Limbs; 3]>,
    g_scalar: &Limbs,
    cpu: CpuPoint,
) -> &'r mut [Limbs; 3] {
    cfg_if! {
        if #[cfg(any(all(target_arch = "aarch64", target_endian = "little"),
                     target_arch = "x86_64"))] {
            prefixed_extern! {
                unsafe fn p256_point_mul_base_vartime(
                    r: Uninit<[Limbs; 3]>,
                    g_scalar: &Limbs,
                    flags: u32,
                );
            }
            let mut r = r;
            unsafe {
                p256_point_mul_base_vartime(r.reborrow_mut(), g_scalar, cpu_point_mul_flags(cpu));
                r.assume_init()
            }
        } else {
            point_mul_base(r, g_scalar, cpu)
        }
    }
}

pub fn point_add<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    b: &[Limbs; 3],
    cpu: Option<CpuMul>,
) -> &'r mut [Limbs; 3] {
    cfg_if! {
        if #[cfg(target_arch = "x86_64")] {
            prefixed_extern! {
                unsafe fn ecp_nistz256_point_add_adx(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                    b: &[Limbs; 3],
                );
                unsafe fn ecp_nistz256_point_add_nohw(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                    b: &[Limbs; 3],
                );
            }
            if Option::<AdxBmi2>::is_some(&cpu) {
                unsafe {
                    ecp_nistz256_point_add_adx(r.reborrow_mut(), a, b);
                    r.assume_init()
                }
            } else {
                unsafe {
                    ecp_nistz256_point_add_nohw(r.reborrow_mut(), a, b);
                    r.assume_init()
                }
            }
        } else {
            prefixed_extern! {
                unsafe fn p256_point_add(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                    b: &[Limbs; 3],
                );
            }
            let _ = cpu;
            unsafe {
                p256_point_add(r.reborrow_mut(), a, b);
                r.assume_init()
            }
        }
    }
}

#[cfg(test)]
pub fn point_add_affine<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    b: &[Limbs; 2],
    cpu: Option<CpuMul>,
) -> &'r mut [Limbs; 3] {
    cfg_if! {
        if #[cfg(target_arch = "x86_64")] {
            prefixed_extern! {
                unsafe fn ecp_nistz256_point_add_affine_adx(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                    b: &[Limbs; 2],
                );
                unsafe fn ecp_nistz256_point_add_affine_nohw(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                    b: &[Limbs; 2],
                );
            }
            if Option::<AdxBmi2>::is_some(&cpu) {
                unsafe {
                    ecp_nistz256_point_add_affine_adx(r.reborrow_mut(), a, b);
                    r.assume_init()
                }
            } else {
                unsafe {
                    ecp_nistz256_point_add_affine_nohw(r.reborrow_mut(), a, b);
                    r.assume_init()
                }
            }
        } else {
            prefixed_extern! {
                unsafe fn p256_point_add_affine(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                    b: &[Limbs; 2],
                );
            }
            let _ = cpu;
            unsafe {
                p256_point_add_affine(r.reborrow_mut(), a, b);
                r.assume_init()
            }
        }
    }
}

#[cfg(test)]
pub fn point_double<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    cpu: Option<CpuMul>,
) -> &'r mut [Limbs; 3] {
    cfg_if! {
        if #[cfg(target_arch = "x86_64")] {
            prefixed_extern! {
                unsafe fn ecp_nistz256_point_double_adx(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                );
                unsafe fn ecp_nistz256_point_double_nohw(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                );
            }
            if Option::<AdxBmi2>::is_some(&cpu) {
                unsafe {
                    ecp_nistz256_point_double_adx(r.reborrow_mut(), a);
                    r.assume_init()
                }
            } else {
                unsafe {
                    ecp_nistz256_point_double_nohw(r.reborrow_mut(), a);
                    r.assume_init()
                }
            }
        } else {
            prefixed_extern! {
                unsafe fn p256_point_double(
                    r: Uninit<[Limbs; 3]>,
                    a: &[Limbs; 3],
                );
            }
            let _ = cpu;
            unsafe {
                p256_point_double(r.reborrow_mut(), a);
                r.assume_init()
            }
        }
    }
}

/// The group order, with the CPU features to use.
#[derive(Clone, Copy)]
pub struct N(pub Option<CpuMul>);

impl Modulus for N {
    type Limbs = Limbs;

    fn mul<'r>(self, mut r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
        let Self(cpu) = self;
        cfg_if! {
            if #[cfg(target_arch = "x86_64")] {
                prefixed_extern! {
                    unsafe fn ecp_nistz256_ord_mul_mont_adx(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        b: &Limbs,
                    );
                    unsafe fn ecp_nistz256_ord_mul_mont_nohw(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        b: &Limbs,
                    );
                }
                if Option::<AdxBmi2>::is_some(&cpu) {
                    unsafe {
                        ecp_nistz256_ord_mul_mont_adx(r.reborrow_mut(), a, b);
                        r.assume_init()
                    }
                } else {
                    unsafe {
                        ecp_nistz256_ord_mul_mont_nohw(r.reborrow_mut(), a, b);
                        r.assume_init()
                    }
                }
            } else {
                prefixed_extern! {
                    unsafe fn p256_scalar_mul_mont(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        b: &Limbs,
                    );
                }
                let _ = cpu;
                unsafe {
                    p256_scalar_mul_mont(r.reborrow_mut(), a, b);
                    r.assume_init()
                }
            }
        }
    }

    #[inline]
    fn sqr<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
        self.sqr_repeated(r, a, NonZero::<LeakyWord>::MIN)
    }
}

impl N {
    /// Writes `a` squared `rep` times.
    pub fn sqr_repeated<'r>(
        self,
        mut r: Uninit<'r, Limbs>,
        a: &Limbs,
        rep: NonZero<LeakyWord>,
    ) -> &'r mut Limbs {
        let Self(cpu) = self;
        const _: () = assert!(size_of::<LeakyWord>() == size_of::<Limb>());
        cfg_if! {
            if #[cfg(target_arch = "x86_64")] {
                prefixed_extern! {
                    unsafe fn ecp_nistz256_ord_sqr_mont_adx(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        rep: NonZero<LeakyWord>,
                    );
                    unsafe fn ecp_nistz256_ord_sqr_mont_nohw(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        rep: NonZero<LeakyWord>,
                    );
                }
                if Option::<AdxBmi2>::is_some(&cpu) {
                    unsafe {
                        ecp_nistz256_ord_sqr_mont_adx(r.reborrow_mut(), a, rep);
                        r.assume_init()
                    }
                } else {
                    unsafe {
                        ecp_nistz256_ord_sqr_mont_nohw(r.reborrow_mut(), a, rep);
                        r.assume_init()
                    }
                }
            } else {
                prefixed_extern! {
                    unsafe fn p256_scalar_sqr_rep_mont(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        rep: NonZero<LeakyWord>,
                    );
                }
                let _ = cpu;
                unsafe {
                    p256_scalar_sqr_rep_mont(r.reborrow_mut(), a, rep);
                    r.assume_init()
                }
            }
        }
    }
}

/// The field order, with the CPU features to use.
#[derive(Clone, Copy)]
pub struct Q(pub Option<CpuMul>);

impl Modulus for Q {
    type Limbs = Limbs;

    fn mul<'r>(self, mut r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
        let Self(cpu) = self;
        cfg_if! {
            if #[cfg(target_arch = "x86_64")] {
                prefixed_extern! {
                    unsafe fn ecp_nistz256_mul_mont_adx(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        b: &Limbs,
                    );
                    unsafe fn ecp_nistz256_mul_mont_nohw(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        b: &Limbs,
                    );
                }
                if Option::<AdxBmi2>::is_some(&cpu) {
                    unsafe {
                        ecp_nistz256_mul_mont_adx(r.reborrow_mut(), a, b);
                        r.assume_init()
                    }
                } else {
                    unsafe {
                        ecp_nistz256_mul_mont_nohw(r.reborrow_mut(), a, b);
                        r.assume_init()
                    }
                }
            } else {
                prefixed_extern! {
                    unsafe fn p256_mul_mont(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        b: &Limbs,
                    );
                }
                let _ = cpu;
                unsafe {
                    p256_mul_mont(r.reborrow_mut(), a, b);
                    r.assume_init()
                }
            }
        }
    }

    fn sqr<'r>(self, mut r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
        let Self(cpu) = self;
        cfg_if! {
            if #[cfg(target_arch = "x86_64")] {
                prefixed_extern! {
                    unsafe fn ecp_nistz256_sqr_mont_adx(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                    );
                    unsafe fn ecp_nistz256_sqr_mont_nohw(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                    );
                }
                if Option::<AdxBmi2>::is_some(&cpu) {
                    unsafe {
                        ecp_nistz256_sqr_mont_adx(r.reborrow_mut(), a);
                        r.assume_init()
                    }
                } else {
                    unsafe {
                        ecp_nistz256_sqr_mont_nohw(r.reborrow_mut(), a);
                        r.assume_init()
                    }
                }
            } else {
                prefixed_extern! {
                    unsafe fn p256_sqr_mont(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                    );
                }
                let _ = cpu;
                unsafe {
                    p256_sqr_mont(r.reborrow_mut(), a);
                    r.assume_init()
                }
            }
        }
    }
}
