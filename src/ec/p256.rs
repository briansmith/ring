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

use crate::{
    bb::LeakyWord,
    limb::{LIMB_BITS, Limb},
    polyfill::{
        slots::{self, Storage},
        uninit::Uninit,
    },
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

/// Writes `a**-1 (mod n)`, or zero if `a` is zero. `a` and the result are
/// Montgomery-encoded. The intermediate values are written to `storage`.
pub fn scalar_inv_mont<'r>(
    r: Uninit<'r, Limbs>,
    storage: &mut Storage<Limbs, 13>,
    a: &Limbs,
    cpu: Option<CpuMul>,
) -> &'r mut Limbs {
    // Calculate the modular inverse of scalar |a| using Fermat's Little
    // Theorem:
    //
    //    a**-1 (mod n) == a**(n - 2) (mod n)
    //
    // The exponent (n - 2) is:
    //
    //    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f

    // `a` squared `REP` times, then multiplied by `b`, written to `out`.
    // Returns the result and the slot that is free afterwards.
    #[inline]
    fn sqr_mul<'s, const REP: LeakyWord>(
        out: Uninit<'s, Limbs>,
        tmp: Uninit<'s, Limbs>,
        a: &Limbs,
        b: &Limbs,
        cpu: Option<CpuMul>,
    ) -> (&'s mut Limbs, Uninit<'s, Limbs>) {
        let t = scalar_sqr_rep_mont(tmp, a, const { NonZero::new(REP).unwrap() }, cpu);
        let r = scalar_mul_mont(out, t, b, cpu);
        (r, t.into())
    }

    // Like `sqr_mul`, but the result replaces `acc`.
    #[inline]
    fn sqr_mul_acc<'s, const REP: LeakyWord>(
        acc: &'s mut Limbs,
        tmp: Uninit<'s, Limbs>,
        b: &Limbs,
        cpu: Option<CpuMul>,
    ) -> (&'s mut Limbs, Uninit<'s, Limbs>) {
        let t = scalar_sqr_rep_mont(tmp, acc, const { NonZero::new(REP).unwrap() }, cpu);
        let r = scalar_mul_mont(acc.into(), t, b, cpu);
        (r, t.into())
    }

    let sqr = |out, a: &Limbs| scalar_sqr_rep_mont(out, a, NonZero::<LeakyWord>::MIN, cpu);
    let mul = |out, a: &Limbs, b: &Limbs| scalar_mul_mont(out, a, b, cpu);

    let [
        s_0,
        s_1,
        s_2,
        s_3,
        s_4,
        s_5,
        s_6,
        s_7,
        s_8,
        s_9,
        s_10,
        s_11,
        t,
    ] = storage.slots();

    let b_1 = a;

    let b_10 = sqr(s_0, b_1); // 2
    let b_100 = sqr(s_1, b_10); // 4
    let b_101 = mul(s_2, b_100, b_1); // 5
    let b_111 = mul(s_3, b_101, b_10); // 7

    let b_1000 = sqr(b_10.into(), b_100); // 8
    let b_10000 = sqr(s_4, b_1000); // 16
    let b_100000 = sqr(b_1000.into(), b_10000); // 32

    let b_100111 = mul(b_10000.into(), b_111, b_100000); // 39 = 7 + 32
    let b_101011 = mul(s_5, b_100, b_100111); // 43 = 4 + 39
    let b_101111 = mul(s_6, b_100, b_101011); // 47 = 4 + 43
    let b_1001111 = mul(b_100.into(), b_100000, b_101111); // 79 = 32 + 47
    let b_86 = sqr(s_7, b_101011); // 86 = 43 * 2
    let b_1011011 = mul(s_8, b_101, b_86); // 91 = 5 + 86
    let b_92 = mul(b_86.into(), b_1, b_1011011); // 92 = 1 + 91
    let b_1100011 = mul(s_9, b_111, b_92); // 99 = 7 + 92
    let b_10111111 = mul(s_10, b_92, b_1100011); // 191 = 92 + 99
    let b_11011111 = mul(b_92.into(), b_100000, b_10111111); // 223 = 32 + 191

    let ff = mul(s_11, b_100000, b_11011111); // 255 = 32 + 223
    let (ffff, t) = sqr_mul::<{ 0 + 8 }>(b_100000.into(), t, ff, ff, cpu);
    let (ffffffff, t) = sqr_mul::<{ 0 + 16 }>(ff.into(), t, ffff, ffff, cpu);

    // ffffffff00000000ffffffff
    let (acc, t) = sqr_mul::<{ 32 + 32 }>(ffff.into(), t, ffffffff, ffffffff, cpu);

    // ffffffff00000000ffffffffffffffff
    let (acc, t) = sqr_mul_acc::<{ 0 + 32 }>(acc, t, ffffffff, cpu);

    // The rest of the exponent, in binary, is:
    //
    //    1011110011100110111110101010110110100111000101111001111010000100
    //    1111001110111001110010101100001011111100011000110010010101001111

    let (acc, t) = sqr_mul_acc::<6>(acc, t, b_101111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 2 + 3 }>(acc, t, b_111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 2 + 8 }>(acc, t, b_11011111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 1 + 3 }>(acc, t, b_101, cpu);
    let (acc, t) = sqr_mul_acc::<{ 1 + 7 }>(acc, t, b_1011011, cpu);
    let (acc, t) = sqr_mul_acc::<{ 1 + 6 }>(acc, t, b_100111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 3 + 6 }>(acc, t, b_101111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 2 + 3 }>(acc, t, b_111, cpu);
    let (acc, t) = sqr_mul_acc::<3>(acc, t, b_101, cpu);
    let (acc, t) = sqr_mul_acc::<{ 4 + 7 }>(acc, t, b_1001111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 2 + 3 }>(acc, t, b_111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 1 + 3 }>(acc, t, b_111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 2 + 3 }>(acc, t, b_111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 2 + 6 }>(acc, t, b_101011, cpu);
    let (acc, t) = sqr_mul_acc::<{ 4 + 8 }>(acc, t, b_10111111, cpu);
    let (acc, t) = sqr_mul_acc::<{ 3 + 7 }>(acc, t, b_1100011, cpu);
    let (acc, t) = sqr_mul_acc::<{ 2 + 1 }>(acc, t, b_1, cpu);
    let (acc, t) = sqr_mul_acc::<{ 2 + 3 }>(acc, t, b_101, cpu);
    let acc = scalar_sqr_rep_mont(t, acc, const { NonZero::new(1 + 7).unwrap() }, cpu);
    scalar_mul_mont(r, acc, b_1001111, cpu)
}

pub fn scalar_mul_mont<'r>(
    mut r: Uninit<'r, Limbs>,
    a: &Limbs,
    b: &Limbs,
    cpu: Option<CpuMul>,
) -> &'r mut Limbs {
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

/// Writes `a` squared `rep` times.
pub fn scalar_sqr_rep_mont<'r>(
    mut r: Uninit<'r, Limbs>,
    a: &Limbs,
    rep: NonZero<LeakyWord>,
    cpu: Option<CpuMul>,
) -> &'r mut Limbs {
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

/// Writes `a**-2 (mod q)`, or zero if `a` is zero. `a` and the result are
/// Montgomery-encoded. The intermediate values are written to `storage`.
pub fn elem_inv_squared_mont<'r>(
    r: Uninit<'r, Limbs>,
    storage: &mut Storage<Limbs, 5>,
    a: &Limbs,
    cpu: Option<CpuMul>,
) -> &'r mut Limbs {
    // Calculate a**-2 (mod q) == a**(q - 3) (mod q)
    //
    // The exponent (q - 3) is:
    //
    //    0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc

    // `a` squared `REP` times, then multiplied by `b`. The first squaring is
    // written to `out`. Returns the result and the slot that is free
    // afterwards.
    #[inline]
    fn sqr_mul<'s, const REP: LeakyWord>(
        out: Uninit<'s, Limbs>,
        tmp: Uninit<'s, Limbs>,
        a: &Limbs,
        b: &Limbs,
        cpu: Option<CpuMul>,
    ) -> (&'s mut Limbs, Uninit<'s, Limbs>) {
        let rep = const { NonZero::new(REP).unwrap() };
        let (t, free) = slots::write_repeated(out, tmp, a, rep, |r, a| elem_sqr_mont(r, a, cpu));
        let r = elem_mul_mont(free, t, b, cpu);
        (r, t.into())
    }

    // Like `sqr_mul`, but the result replaces `acc`.
    #[inline]
    fn sqr_mul_acc<'s, const REP: LeakyWord>(
        acc: &'s mut Limbs,
        tmp: Uninit<'s, Limbs>,
        b: &Limbs,
        cpu: Option<CpuMul>,
    ) -> (&'s mut Limbs, Uninit<'s, Limbs>) {
        let rep = const { NonZero::new(REP).unwrap() };
        let (t, free) = slots::rewrite_repeated(acc, tmp, rep, |r, a| elem_sqr_mont(r, a, cpu));
        let r = elem_mul_mont(free, t, b, cpu);
        (r, t.into())
    }

    let [s_0, s_1, s_2, s_3, t] = storage.slots();

    let b_1 = a;
    let (b_11, t) = sqr_mul::<1>(s_0, t, b_1, b_1, cpu);
    let (b_111, t) = sqr_mul::<1>(s_1, t, b_11, b_1, cpu);
    let (f_11, t) = sqr_mul::<3>(s_2, t, b_111, b_111, cpu);
    let (fff, t) = sqr_mul::<6>(s_3, t, f_11, f_11, cpu);
    let (fff_111, t) = sqr_mul::<3>(f_11.into(), t, fff, b_111, cpu);
    let (fffffff_11, t) = sqr_mul::<15>(b_111.into(), t, fff_111, fff_111, cpu);
    let (ffffffff, t) = sqr_mul::<2>(fff_111.into(), t, fffffff_11, b_11, cpu);

    // ffffffff00000001
    let (acc, t) = sqr_mul::<{ 31 + 1 }>(b_11.into(), t, ffffffff, b_1, cpu);

    // ffffffff00000001000000000000000000000000ffffffff
    let (acc, t) = sqr_mul_acc::<{ 96 + 32 }>(acc, t, ffffffff, cpu);

    // ffffffff00000001000000000000000000000000ffffffffffffffff
    let (acc, t) = sqr_mul_acc::<32>(acc, t, ffffffff, cpu);

    // ffffffff00000001000000000000000000000000fffffffffffffffffffffff_11
    let (acc, t) = sqr_mul_acc::<30>(acc, t, fffffff_11, cpu);

    // ffffffff00000001000000000000000000000000fffffffffffffffffffffffc
    let acc = elem_sqr_mont(t, acc, cpu);
    elem_sqr_mont(r, acc, cpu)
}

pub fn elem_mul_mont<'r>(
    mut r: Uninit<'r, Limbs>,
    a: &Limbs,
    b: &Limbs,
    cpu: Option<CpuMul>,
) -> &'r mut Limbs {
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

pub fn elem_sqr_mont<'r>(
    mut r: Uninit<'r, Limbs>,
    a: &Limbs,
    cpu: Option<CpuMul>,
) -> &'r mut Limbs {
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
