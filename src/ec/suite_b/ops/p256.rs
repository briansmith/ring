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

use super::{
    PublicModulus,
    elem::{CpuFeatures, binary_op, binary_op_assign, prefix, prefix_mut},
    elem_sqr_rep, *,
};
use cfg_if::cfg_if;

pub(super) const NUM_LIMBS: usize = 256 / LIMB_BITS;

pub static COMMON_OPS: CommonOps = CommonOps {
    num_limbs: elem::NumLimbs::P256,

    q: PublicModulus {
        p: limbs_from_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        rr: PublicElem::from_hex("4fffffffdfffffffffffffffefffffffbffffffff0000000000000003"),
    },
    n: PublicElem::from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),

    a: PublicElem::from_hex("fffffffc00000004000000000000000000000003fffffffffffffffffffffffc"),
    b: PublicElem::from_hex("dc30061d04874834e5a220abf7212ed6acf005cd78843090d89cdf6229c4bddf"),

    elem_mul_mont: p256_mul_mont,
    elem_mul_mont_assign: p256_mul_mont_assign,
    elem_sqr_mont: p256_sqr_mont,
    elem_sqr_mont_assign: p256_sqr_mont_assign,
};

#[cfg(test)]
pub(super) static GENERATOR: (PublicElem<R>, PublicElem<R>) = (
    PublicElem::from_hex("18905f76a53755c679fb732b7762251075ba95fc5fedb60179e730d418a9143c"),
    PublicElem::from_hex("8571ff1825885d85d2e88688dd21f3258b4ab8e4ba19e45cddf25357ce95560a"),
);

pub static PRIVATE_KEY_OPS: PrivateKeyOps = PrivateKeyOps {
    common: &COMMON_OPS,
    elem_inv_squared: p256_elem_inv_squared,
    point_mul_base_impl: p256_point_mul_base_impl,
    point_mul_impl: p256_point_mul_impl,
    point_add_jacobian_impl: p256_point_add,
};

fn p256_elem_inv_squared(q: &Modulus<Q>, a: &Elem<R>) -> Elem<R> {
    // Calculate a**-2 (mod q) == a**(q - 3) (mod q)
    //
    // The exponent (q - 3) is:
    //
    //    0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc

    #[inline]
    fn sqr_rep<const REP: LeakyWord>(q: &Modulus<Q>, a: &Elem<R>) -> Elem<R> {
        elem_sqr_rep(
            &COMMON_OPS,
            a,
            const { NonZero::new(REP).unwrap() },
            q.cpu(),
        )
    }

    #[inline]
    fn sqr_rep_acc<const REP: LeakyWord>(q: &Modulus<Q>, acc: &mut Elem<R>) {
        *acc = sqr_rep::<REP>(q, acc);
    }

    #[inline]
    fn sqr_mul<const REP: LeakyWord>(q: &Modulus<Q>, a: &Elem<R>, b: &Elem<R>) -> Elem<R> {
        q.elem_product(&sqr_rep::<REP>(q, a), b)
    }

    #[inline]
    fn sqr_mul_acc<const REP: LeakyWord>(q: &Modulus<Q>, acc: &mut Elem<R>, b: &Elem<R>) {
        sqr_rep_acc::<REP>(q, acc);
        q.elem_mul(acc, b)
    }

    let b_1 = &a;
    let b_11 = sqr_mul::<1>(q, b_1, b_1);
    let b_111 = sqr_mul::<1>(q, &b_11, b_1);
    let f_11 = sqr_mul::<3>(q, &b_111, &b_111);
    let fff = sqr_mul::<6>(q, &f_11, &f_11);
    let fff_111 = sqr_mul::<3>(q, &fff, &b_111);
    let fffffff_11 = sqr_mul::<15>(q, &fff_111, &fff_111);
    let ffffffff = sqr_mul::<2>(q, &fffffff_11, &b_11);

    // ffffffff00000001
    let mut acc = sqr_mul::<{ 31 + 1 }>(q, &ffffffff, b_1);

    // ffffffff00000001000000000000000000000000ffffffff
    sqr_mul_acc::<{ 96 + 32 }>(q, &mut acc, &ffffffff);

    // ffffffff00000001000000000000000000000000ffffffffffffffff
    sqr_mul_acc::<32>(q, &mut acc, &ffffffff);

    // ffffffff00000001000000000000000000000000fffffffffffffffffffffff_11
    sqr_mul_acc::<30>(q, &mut acc, &fffffff_11);

    // ffffffff00000001000000000000000000000000fffffffffffffffffffffffc
    q.elem_square(&mut acc);
    q.elem_square(&mut acc);

    acc
}

// The `flags` argument of the C functions that choose between implementations
// based on CPU features. Keep in sync with `P256_FLAG_*` in p256-nistz.h. The C
// code ignores it except on x86_64.
fn flags(cpu: CpuFeatures) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        const ADX_BMI2: u32 = 1 << 0;
        const AVX2: u32 = 1 << 1;
        (if cpu.adx_bmi2.is_some() { ADX_BMI2 } else { 0 })
            | (if cpu.avx2.is_some() { AVX2 } else { 0 })
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = cpu;
        0
    }
}

fn p256_point_mul_base_impl(g_scalar: &Scalar, cpu: CpuFeatures) -> Point {
    prefixed_extern! {
        unsafe fn p256_point_mul_base(
            r: *mut [Limb; 3 * NUM_LIMBS],
            g_scalar: *const [Limb; NUM_LIMBS],
            flags: u32,
        );
    }

    let flags = flags(cpu);
    let mut r = Point::new_at_infinity();
    unsafe {
        p256_point_mul_base(prefix_mut(&mut r.xyz), prefix(&g_scalar.limbs), flags);
    }
    r
}

fn p256_point_mul_impl(
    p_scalar: &Scalar,
    (p_x, p_y): &(Elem<R>, Elem<R>),
    cpu: CpuFeatures,
) -> Point {
    prefixed_extern! {
        unsafe fn p256_point_mul(
            r: *mut [Limb; 3 * NUM_LIMBS],
            p_scalar: *const [Limb; NUM_LIMBS],
            p_x: *const [Limb; NUM_LIMBS],
            p_y: *const [Limb; NUM_LIMBS],
            flags: u32,
        );
    }

    let flags = flags(cpu);
    let mut r = Point::new_at_infinity();
    unsafe {
        p256_point_mul(
            prefix_mut(&mut r.xyz),
            prefix(&p_scalar.limbs),
            prefix(&p_x.limbs),
            prefix(&p_y.limbs),
            flags,
        );
    }
    r
}

pub static PUBLIC_KEY_OPS: PublicKeyOps = PublicKeyOps {
    common: &COMMON_OPS,
};

pub static SCALAR_OPS: ScalarOps = ScalarOps {
    common: &COMMON_OPS,
    scalar_mul_mont: p256_scalar_mul_mont,
};

pub static PUBLIC_SCALAR_OPS: PublicScalarOps = PublicScalarOps {
    scalar_ops: &SCALAR_OPS,
    public_key_ops: &PUBLIC_KEY_OPS,

    twin_mul,

    q_minus_n: PublicElem::from_hex("4319055358e8617b0c46353d039cdaae"),

    // TODO: Use an optimized variable-time implementation.
    scalar_inv_to_mont_vartime: |s, cpu| PRIVATE_SCALAR_OPS.scalar_inv_to_mont(s, cpu),
};

fn point_mul_base_vartime(g_scalar: &Scalar, cpu: CpuFeatures) -> Point {
    cfg_if! {
        if #[cfg(any(all(target_arch = "aarch64", target_endian = "little"),
                         target_arch = "x86_64"))] {
            prefixed_extern! {
                unsafe fn p256_point_mul_base_vartime(
                    r: *mut [Limb; 3 * NUM_LIMBS],
                    g_scalar: *const [Limb; NUM_LIMBS],
                    flags: u32,
                );
            }
            let flags = flags(cpu);
            let mut scaled_g = Point::new_at_infinity();
            unsafe {
                p256_point_mul_base_vartime(
                    prefix_mut(&mut scaled_g.xyz),
                    prefix(&g_scalar.limbs),
                    flags);
            }
            scaled_g
        } else {
            p256_point_mul_base_impl(g_scalar, cpu)
        }
    }
}

fn twin_mul(
    g_scalar: &Scalar,
    p_scalar: &Scalar,
    p_xy: &(Elem<R>, Elem<R>),
    cpu: cpu::Features,
) -> Point {
    // XXX: This is inefficient for the same reason as `twin_mul_inefficient`
    // when we don't have `p256_point_mul_base_vartime`.
    let scaled_g = point_mul_base_vartime(g_scalar, cpu.into());
    let scaled_p = PRIVATE_KEY_OPS.point_mul(p_scalar, p_xy, cpu);
    PRIVATE_KEY_OPS.point_sum(&scaled_g, &scaled_p, cpu)
}

pub static PRIVATE_SCALAR_OPS: PrivateScalarOps = PrivateScalarOps {
    scalar_ops: &SCALAR_OPS,

    oneRR_mod_n: PublicScalar::from_hex(
        "66e12d94f3d956202845b2392b6bec594699799c49bd6fa683244c95be79eea2",
    ),
    scalar_inv_to_mont: p256_scalar_inv_to_mont,
};

fn p256_scalar_inv_to_mont(a: Scalar<R>, cpu: cpu::Features) -> Scalar<R> {
    // Calculate the modular inverse of scalar |a| using Fermat's Little
    // Theorem:
    //
    //    a**-1 (mod n) == a**(n - 2) (mod n)
    //
    // The exponent (n - 2) is:
    //
    //    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f

    #[inline]
    fn mul(a: &Scalar<R>, b: &Scalar<R>, cpu: cpu::Features) -> Scalar<R> {
        binary_op(p256_scalar_mul_mont, a, b, cpu.into())
    }

    #[inline]
    fn sqr(a: &Scalar<R>, cpu: cpu::Features) -> Scalar<R> {
        sqr_rep::<1>(a, cpu)
    }

    #[inline]
    fn sqr_rep<const REP: LeakyWord>(a: &Scalar<R>, cpu: cpu::Features) -> Scalar<R> {
        scalar_sqr_rep(a, const { NonZero::new(REP).unwrap() }, cpu)
    }

    #[inline]
    fn sqr_rep_acc<const REP: LeakyWord>(acc: &mut Scalar<R>, cpu: cpu::Features) {
        *acc = sqr_rep::<REP>(acc, cpu);
    }

    #[inline]
    fn sqr_mul<const REP: LeakyWord>(
        a: &Scalar<R>,
        b: &Scalar<R>,
        cpu: cpu::Features,
    ) -> Scalar<R> {
        mul(&sqr_rep::<REP>(a, cpu), b, cpu)
    }

    #[inline]
    fn sqr_mul_acc<const REP: LeakyWord>(acc: &mut Scalar<R>, b: &Scalar<R>, cpu: cpu::Features) {
        sqr_rep_acc::<REP>(acc, cpu);
        binary_op_assign(p256_scalar_mul_mont_assign, acc, b, cpu.into());
    }

    let b_1 = &a;

    let b_10 = sqr(b_1, cpu); // 2
    let b_100 = sqr(&b_10, cpu); // 4
    let b_101 = mul(&b_100, b_1, cpu); // 5
    let b_111 = mul(&b_101, &b_10, cpu); // 7

    let b_1000 = sqr(&b_100, cpu); // 8
    let b_10000 = sqr(&b_1000, cpu); // 16
    let b_100000 = sqr(&b_10000, cpu); // 32

    let b_100111 = mul(&b_111, &b_100000, cpu); // 39 = 7 + 32
    let b_101011 = mul(&b_100, &b_100111, cpu); // 43 = 4 + 39
    let b_101111 = mul(&b_100, &b_101011, cpu); // 47 = 4 + 39
    let b_1001111 = mul(&b_100000, &b_101111, cpu); // 79 = 32 + 47
    let b_86 = sqr(&b_101011, cpu); // 86 = 43 * 2
    let b_1011011 = mul(&b_101, &b_86, cpu); // 91 = 5 + 86
    let b_92 = mul(b_1, &b_1011011, cpu); // 92 = 1 + 91
    let b_1100011 = mul(&b_111, &b_92, cpu); // 99 = 7 + 92
    let b_10111111 = mul(&b_92, &b_1100011, cpu); // 191 = 92 + 99
    let b_11011111 = mul(&b_100000, &b_10111111, cpu); // 223 = 32 + 191

    let ff = mul(&b_100000, &b_11011111, cpu); // 255 = 32 + 223
    let ffff = sqr_mul::<{ 0 + 8 }>(&ff, &ff, cpu);
    let ffffffff = sqr_mul::<{ 0 + 16 }>(&ffff, &ffff, cpu);

    // ffffffff00000000ffffffff
    let mut acc = sqr_mul::<{ 32 + 32 }>(&ffffffff, &ffffffff, cpu);

    // ffffffff00000000ffffffffffffffff
    sqr_mul_acc::<{ 0 + 32 }>(&mut acc, &ffffffff, cpu);

    // The rest of the exponent, in binary, is:
    //
    //    1011110011100110111110101010110110100111000101111001111010000100
    //    1111001110111001110010101100001011111100011000110010010101001111

    sqr_mul_acc::<6>(&mut acc, &b_101111, cpu);
    sqr_mul_acc::<{ 2 + 3 }>(&mut acc, &b_111, cpu);
    sqr_mul_acc::<{ 2 + 8 }>(&mut acc, &b_11011111, cpu);
    sqr_mul_acc::<{ 1 + 3 }>(&mut acc, &b_101, cpu);
    sqr_mul_acc::<{ 1 + 7 }>(&mut acc, &b_1011011, cpu);
    sqr_mul_acc::<{ 1 + 6 }>(&mut acc, &b_100111, cpu);
    sqr_mul_acc::<{ 3 + 6 }>(&mut acc, &b_101111, cpu);
    sqr_mul_acc::<{ 2 + 3 }>(&mut acc, &b_111, cpu);
    sqr_mul_acc::<3>(&mut acc, &b_101, cpu);
    sqr_mul_acc::<{ 4 + 7 }>(&mut acc, &b_1001111, cpu);
    sqr_mul_acc::<{ 2 + 3 }>(&mut acc, &b_111, cpu);
    sqr_mul_acc::<{ 1 + 3 }>(&mut acc, &b_111, cpu);
    sqr_mul_acc::<{ 2 + 3 }>(&mut acc, &b_111, cpu);
    sqr_mul_acc::<{ 2 + 6 }>(&mut acc, &b_101011, cpu);
    sqr_mul_acc::<{ 4 + 8 }>(&mut acc, &b_10111111, cpu);
    sqr_mul_acc::<{ 3 + 7 }>(&mut acc, &b_1100011, cpu);
    sqr_mul_acc::<{ 2 + 1 }>(&mut acc, b_1, cpu);
    sqr_mul_acc::<{ 2 + 3 }>(&mut acc, &b_101, cpu);
    sqr_mul_acc::<{ 1 + 7 }>(&mut acc, &b_1001111, cpu);

    acc
}

// Returns `a` squared `rep` times.
fn scalar_sqr_rep(a: &Scalar<R>, rep: NonZero<LeakyWord>, cpu: cpu::Features) -> Scalar<R> {
    Scalar {
        limbs: p256_scalar_sqr_rep_mont(&a.limbs, rep.get(), cpu.into()),
        m: PhantomData,
        encoding: PhantomData,
    }
}

mod ffi {
    use super::{LeakyWord, Limb, NUM_LIMBS};

    // On x86_64 these take a `flags` argument; see `super::flags`.
    prefixed_extern! {
        pub(super) unsafe fn p256_mul_mont(
            r: *mut [Limb; NUM_LIMBS],
            a: *const [Limb; NUM_LIMBS],
            b: *const [Limb; NUM_LIMBS],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
        pub(super) unsafe fn p256_sqr_mont(
            r: *mut [Limb; NUM_LIMBS],
            a: *const [Limb; NUM_LIMBS],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
        pub(super) unsafe fn p256_point_add(
            r: *mut [Limb; 3 * NUM_LIMBS],
            a: *const [Limb; 3 * NUM_LIMBS],
            b: *const [Limb; 3 * NUM_LIMBS],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
        pub(super) unsafe fn p256_scalar_mul_mont(
            r: *mut [Limb; NUM_LIMBS],
            a: *const [Limb; NUM_LIMBS],
            b: *const [Limb; NUM_LIMBS],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
        pub(super) unsafe fn p256_scalar_sqr_rep_mont(
            r: *mut [Limb; NUM_LIMBS],
            a: *const [Limb; NUM_LIMBS],
            rep: LeakyWord,
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }

    #[cfg(test)]
    prefixed_extern! {
        pub(super) unsafe fn p256_point_double(
            r: *mut [Limb; 3 * NUM_LIMBS],
            a: *const [Limb; 3 * NUM_LIMBS],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
        pub(super) unsafe fn p256_point_add_affine(
            r: *mut [Limb; 3 * NUM_LIMBS],
            a: *const [Limb; 3 * NUM_LIMBS],
            b: *const [Limb; 2 * NUM_LIMBS],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }
}

// Calls `ffi::$name` with `$args`, plus `flags(cpu)` on x86_64.
macro_rules! call_ffi {
    ( $name:ident ( $( $arg:expr ),* ), $cpu:expr ) => {{
        let cpu: CpuFeatures = $cpu;
        #[cfg(target_arch = "x86_64")]
        {
            let flags = flags(cpu);
            unsafe { ffi::$name($( $arg, )* flags) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        unsafe {
            let _ = cpu;
            ffi::$name($( $arg ),*)
        }
    }};
}

fn p256_mul_mont(a: &elem::Limbs, b: &elem::Limbs, cpu: CpuFeatures) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    call_ffi!(p256_mul_mont(prefix_mut(&mut r), prefix(a), prefix(b)), cpu);
    r
}

fn p256_mul_mont_assign(acc: &mut elem::Limbs, b: &elem::Limbs, cpu: CpuFeatures) {
    let acc: *mut [Limb; NUM_LIMBS] = prefix_mut(acc);
    call_ffi!(p256_mul_mont(acc, acc.cast_const(), prefix(b)), cpu)
}

fn p256_sqr_mont(a: &elem::Limbs, cpu: CpuFeatures) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    call_ffi!(p256_sqr_mont(prefix_mut(&mut r), prefix(a)), cpu);
    r
}

fn p256_sqr_mont_assign(acc: &mut elem::Limbs, cpu: CpuFeatures) {
    let acc: *mut [Limb; NUM_LIMBS] = prefix_mut(acc);
    call_ffi!(p256_sqr_mont(acc, acc.cast_const()), cpu)
}

fn p256_point_add(a: &Point, b: &Point, cpu: CpuFeatures) -> Point {
    let mut r = Point::new_at_infinity();
    call_ffi!(
        p256_point_add(prefix_mut(&mut r.xyz), prefix(&a.xyz), prefix(&b.xyz)),
        cpu
    );
    r
}

fn p256_scalar_mul_mont(a: &elem::Limbs, b: &elem::Limbs, cpu: CpuFeatures) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    call_ffi!(
        p256_scalar_mul_mont(prefix_mut(&mut r), prefix(a), prefix(b)),
        cpu
    );
    r
}

fn p256_scalar_mul_mont_assign(acc: &mut elem::Limbs, b: &elem::Limbs, cpu: CpuFeatures) {
    let acc: *mut [Limb; NUM_LIMBS] = prefix_mut(acc);
    call_ffi!(p256_scalar_mul_mont(acc, acc.cast_const(), prefix(b)), cpu)
}

pub(super) fn p256_scalar_sqr_rep_mont(
    a: &elem::Limbs,
    rep: LeakyWord,
    cpu: CpuFeatures,
) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    call_ffi!(
        p256_scalar_sqr_rep_mont(prefix_mut(&mut r), prefix(a), rep),
        cpu
    );
    r
}

#[cfg(test)]
pub(super) fn p256_point_double(a: &Point, cpu: CpuFeatures) -> Point {
    let mut r = Point::new_at_infinity();
    call_ffi!(
        p256_point_double(prefix_mut(&mut r.xyz), prefix(&a.xyz)),
        cpu
    );
    r
}

#[cfg(test)]
pub(super) fn p256_point_add_affine(
    a: &Point,
    b: &[Limb; 2 * elem::NumLimbs::MAX],
    cpu: CpuFeatures,
) -> Point {
    let mut r = Point::new_at_infinity();
    call_ffi!(
        p256_point_add_affine(prefix_mut(&mut r.xyz), prefix(&a.xyz), prefix(b)),
        cpu
    );
    r
}

#[cfg(test)]
mod tests {
    #[test]
    fn p256_point_mul_base_vartime_test() {
        use super::{super::tests::point_mul_base_tests, *};
        point_mul_base_tests(
            &PRIVATE_KEY_OPS,
            |s, cpu| point_mul_base_vartime(s, cpu.into()),
            test_vector_file!("p256_point_mul_base_tests.txt"),
        );
    }
}
