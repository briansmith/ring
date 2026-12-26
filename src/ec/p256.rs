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

use super::modulus::{FieldOrder, GroupOrder, Modulus};
use crate::{
    bb::LeakyWord,
    limb::{LIMB_BITS, Limb},
    polyfill::{
        slots::{Slot, Storage},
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
    } else if #[cfg(all(target_arch = "aarch64", target_endian = "little"))] {
        use core::convert::Infallible;
        type CpuMul = Infallible;
        type CpuSelect = Infallible;
    } else {
        // There is no P-256 assembly, so scalar multiplication and squaring
        // use the generic Montgomery multiplication.
        use crate::arithmetic::montgomery;
        type CpuMul = montgomery::Cpu;
        type CpuSelect = core::convert::Infallible;
    }
}

#[cfg(not(any(
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
)))]
static N_MODULUS: montgomery::ConstModulus<NUM_LIMBS> =
    montgomery::ConstModulus::new(crate::arithmetic::limbs_from_hex(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    ))
    .unwrap();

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

    // Not inlined where it dispatches on `cpu`, so that a caller with many calls
    // doesn't get a copy of itself for each case.
    #[cfg_attr(target_arch = "x86_64", inline(never))]
    fn mul<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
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
                let mut r = r;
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
            } else if #[cfg(all(target_arch = "aarch64", target_endian = "little"))] {
                prefixed_extern! {
                    unsafe fn p256_scalar_mul_mont(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        b: &Limbs,
                    );
                }
                let _ = cpu;
                let mut r = r;
                unsafe {
                    p256_scalar_mul_mont(r.reborrow_mut(), a, b);
                    r.assume_init()
                }
            } else {
                N_MODULUS.mul_mont(r, a, b, cpu)
            }
        }
    }

    #[inline]
    fn sqr<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
        self.sqr_repeated(r, a, NonZero::<LeakyWord>::MIN)
    }

    // There is a dedicated function for this, which needs only one slot.
    #[inline]
    fn sqr_rep_<'s>(
        self,
        tmp: &'s mut [Slot<Limbs>; 2],
        a: &Limbs,
        rep: NonZero<LeakyWord>,
    ) -> &'s Limbs {
        let [r, _] = tmp;
        self.sqr_repeated(r.uninit(), a, rep)
    }
}

impl N {
    /// Writes `a` squared `rep` times.
    // Not inlined where it dispatches on `cpu`, so that a caller with many calls
    // doesn't get a copy of itself for each case.
    #[cfg_attr(target_arch = "x86_64", inline(never))]
    pub fn sqr_repeated<'r>(
        self,
        r: Uninit<'r, Limbs>,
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
                let mut r = r;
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
            } else if #[cfg(all(target_arch = "aarch64", target_endian = "little"))] {
                prefixed_extern! {
                    unsafe fn p256_scalar_sqr_rep_mont(
                        r: Uninit<Limbs>,
                        a: &Limbs,
                        rep: NonZero<LeakyWord>,
                    );
                }
                let _ = cpu;
                let mut r = r;
                unsafe {
                    p256_scalar_sqr_rep_mont(r.reborrow_mut(), a, rep);
                    r.assume_init()
                }
            } else {
                // XXX: Inefficient. TODO: Make a dedicated squaring routine.
                let r = N_MODULUS.sqr_mont(r, a, cpu);
                for _ in 1..rep.get() {
                    N_MODULUS.sqr_mont_in_place(r, cpu);
                }
                r
            }
        }
    }
}

impl GroupOrder for N {
    type InvStorage = Storage<Limbs, 15>;

    fn inv<'s>(self, storage: &'s mut Self::InvStorage, a: &Limbs) -> &'s Limbs {
        // Calculate the modular inverse of scalar |a| using Fermat's Little
        // Theorem:
        //
        //    a**-1 (mod n) == a**(n - 2) (mod n)
        //
        // The exponent (n - 2) is:
        //
        //    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f

        let n = self;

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
            s_12,
            t @ ..,
        ] = storage.slots();

        let b_1 = a;

        let b_10 = n.sqr(s_0.uninit(), b_1); // 2
        let b_100 = n.sqr(s_1.uninit(), b_10); // 4
        let b_101 = n.mul(s_2.uninit(), b_100, b_1); // 5
        let b_111 = n.mul(s_3.uninit(), b_101, b_10); // 7

        let b_1000 = n.sqr(s_0.uninit(), b_100); // 8
        let b_10000 = n.sqr(s_4.uninit(), b_1000); // 16
        let b_100000 = n.sqr(s_0.uninit(), b_10000); // 32

        let b_100111 = n.mul(s_4.uninit(), b_111, b_100000); // 39 = 7 + 32
        let b_101011 = n.mul(s_5.uninit(), b_100, b_100111); // 43 = 4 + 39
        let b_101111 = n.mul(s_6.uninit(), b_100, b_101011); // 47 = 4 + 43
        let b_1001111 = n.mul(s_1.uninit(), b_100000, b_101111); // 79 = 32 + 47
        let b_86 = n.sqr(s_7.uninit(), b_101011); // 86 = 43 * 2
        let b_1011011 = n.mul(s_8.uninit(), b_101, b_86); // 91 = 5 + 86
        let b_92 = n.mul(s_7.uninit(), b_1, b_1011011); // 92 = 1 + 91
        let b_1100011 = n.mul(s_9.uninit(), b_111, b_92); // 99 = 7 + 92
        let b_10111111 = n.mul(s_10.uninit(), b_92, b_1100011); // 191 = 92 + 99
        let b_11011111 = n.mul(s_7.uninit(), b_100000, b_10111111); // 223 = 32 + 191

        let ff = n.mul(s_11.uninit(), b_100000, b_11011111); // 255 = 32 + 223
        let ffff = n.sqr_mul::<{ 0 + 8 }>(s_0, t, ff, ff);
        let ffffffff = n.sqr_mul::<{ 0 + 16 }>(s_11, t, ffff, ffff);

        // ffffffff00000000ffffffff
        let acc = n.sqr_mul::<{ 32 + 32 }>(s_0, t, ffffffff, ffffffff);

        // ffffffff00000000ffffffffffffffff
        let acc = n.sqr_mul::<{ 0 + 32 }>(s_12, t, acc, ffffffff);

        // The rest of the exponent, in binary, is:
        //
        //    1011110011100110111110101010110110100111000101111001111010000100
        //    1111001110111001110010101100001011111100011000110010010101001111

        let acc = n.sqr_mul::<6>(s_0, t, acc, b_101111);
        let acc = n.sqr_mul::<{ 2 + 3 }>(s_11, t, acc, b_111);
        let acc = n.sqr_mul::<{ 2 + 8 }>(s_0, t, acc, b_11011111);
        let acc = n.sqr_mul::<{ 1 + 3 }>(s_7, t, acc, b_101);
        let acc = n.sqr_mul::<{ 1 + 7 }>(s_0, t, acc, b_1011011);
        let acc = n.sqr_mul::<{ 1 + 6 }>(s_7, t, acc, b_100111);
        let acc = n.sqr_mul::<{ 3 + 6 }>(s_0, t, acc, b_101111);
        let acc = n.sqr_mul::<{ 2 + 3 }>(s_4, t, acc, b_111);
        let acc = n.sqr_mul::<3>(s_0, t, acc, b_101);
        let acc = n.sqr_mul::<{ 4 + 7 }>(s_4, t, acc, b_1001111);
        let acc = n.sqr_mul::<{ 2 + 3 }>(s_0, t, acc, b_111);
        let acc = n.sqr_mul::<{ 1 + 3 }>(s_4, t, acc, b_111);
        let acc = n.sqr_mul::<{ 2 + 3 }>(s_0, t, acc, b_111);
        let acc = n.sqr_mul::<{ 2 + 6 }>(s_3, t, acc, b_101011);
        let acc = n.sqr_mul::<{ 4 + 8 }>(s_0, t, acc, b_10111111);
        let acc = n.sqr_mul::<{ 3 + 7 }>(s_3, t, acc, b_1100011);
        let acc = n.sqr_mul::<{ 2 + 1 }>(s_0, t, acc, b_1);
        let acc = n.sqr_mul::<{ 2 + 3 }>(s_3, t, acc, b_101);
        n.sqr_mul::<{ 1 + 7 }>(s_4, t, acc, b_1001111)
    }
}

/// The field order, with the CPU features to use.
#[derive(Clone, Copy)]
pub struct Q(pub Option<CpuMul>);

impl Modulus for Q {
    type Limbs = Limbs;

    // Not inlined where it dispatches on `cpu`, so that a caller with many calls
    // doesn't get a copy of itself for each case.
    #[cfg_attr(target_arch = "x86_64", inline(never))]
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

    // Not inlined where it dispatches on `cpu`, so that a caller with many calls
    // doesn't get a copy of itself for each case.
    #[cfg_attr(target_arch = "x86_64", inline(never))]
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

impl FieldOrder for Q {
    type InvStorage = Storage<Limbs, 6>;

    fn inv_squared<'s>(self, storage: &'s mut Self::InvStorage, a: &Limbs) -> &'s Limbs {
        // Calculate a**-2 (mod q) == a**(q - 3) (mod q)
        //
        // The exponent (q - 3) is:
        //
        //    0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc

        let q = self;

        let [s_0, s_1, s_2, s_3, t @ ..] = storage.slots();

        let b_1 = a;
        let b_11 = q.sqr_mul::<1>(s_0, t, b_1, b_1);
        let b_111 = q.sqr_mul::<1>(s_1, t, b_11, b_1);
        let f_11 = q.sqr_mul::<3>(s_2, t, b_111, b_111);
        let fff = q.sqr_mul::<6>(s_3, t, f_11, f_11);
        let fff_111 = q.sqr_mul::<3>(s_2, t, fff, b_111);
        let fffffff_11 = q.sqr_mul::<15>(s_1, t, fff_111, fff_111);
        let ffffffff = q.sqr_mul::<2>(s_2, t, fffffff_11, b_11);

        // ffffffff00000001
        let acc = q.sqr_mul::<{ 31 + 1 }>(s_0, t, ffffffff, b_1);

        // ffffffff00000001000000000000000000000000ffffffff
        let acc = q.sqr_mul::<{ 96 + 32 }>(s_3, t, acc, ffffffff);

        // ffffffff00000001000000000000000000000000ffffffffffffffff
        let acc = q.sqr_mul::<32>(s_0, t, acc, ffffffff);

        // ffffffff00000001000000000000000000000000fffffffffffffffffffffff_11
        let acc = q.sqr_mul::<30>(s_2, t, acc, fffffff_11);

        // ffffffff00000001000000000000000000000000fffffffffffffffffffffffc
        q.sqr_rep::<2>(t, acc)
    }
}
