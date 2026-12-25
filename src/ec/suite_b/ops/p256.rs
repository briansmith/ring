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
    elem::{prefix, prefix_chunks, prefix_chunks_mut, prefix_mut},
    elem_sqr_rep, *,
};
use crate::{cpu::GetFeature as _, ec::p256 as imp};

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
    elem_sqr_mont: p256_sqr_mont,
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
    fn sqr_mul<const REP: LeakyWord>(q: &Modulus<Q>, a: &Elem<R>, b: &Elem<R>) -> Elem<R> {
        q.elem_product(&sqr_rep::<REP>(q, a), b)
    }

    #[inline]
    fn sqr_mul_acc<const REP: LeakyWord>(q: &Modulus<Q>, acc: &mut Elem<R>, b: &Elem<R>) {
        *acc = sqr_mul::<REP>(q, acc, b);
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
    q.elem_squared(&q.elem_squared(&acc))
}

fn p256_point_mul_base_impl(g_scalar: &Scalar, cpu: cpu::Features) -> Point {
    let mut r = Point::new_at_infinity();
    let _ = imp::point_mul_base(
        prefix_chunks_mut(&mut r.xyz).into(),
        prefix(&g_scalar.limbs),
        (cpu.get_feature(), cpu.get_feature()),
    );
    r
}

fn p256_point_mul_impl(
    p_scalar: &Scalar,
    (p_x, p_y): &(Elem<R>, Elem<R>),
    cpu: cpu::Features,
) -> Point {
    let p_xy = [prefix(&p_x.limbs), prefix(&p_y.limbs)];
    let mut r = Point::new_at_infinity();
    let _ = imp::point_mul(
        prefix_chunks_mut(&mut r.xyz).into(),
        prefix(&p_scalar.limbs),
        p_xy,
        (cpu.get_feature(), cpu.get_feature()),
    );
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

fn point_mul_base_vartime(g_scalar: &Scalar, cpu: cpu::Features) -> Point {
    let mut r = Point::new_at_infinity();
    let _ = imp::point_mul_base_vartime(
        prefix_chunks_mut(&mut r.xyz).into(),
        prefix(&g_scalar.limbs),
        (cpu.get_feature(), cpu.get_feature()),
    );
    r
}

fn twin_mul(
    g_scalar: &Scalar,
    p_scalar: &Scalar,
    p_xy: &(Elem<R>, Elem<R>),
    cpu: cpu::Features,
) -> Point {
    // XXX: This is inefficient for the same reason as `twin_mul_inefficient`
    // when we don't have `p256_point_mul_base_vartime`.
    let scaled_g = point_mul_base_vartime(g_scalar, cpu);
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
        mul_mont(p256_scalar_mul_mont, a, b, cpu)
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
    fn sqr_mul<const REP: LeakyWord>(
        a: &Scalar<R>,
        b: &Scalar<R>,
        cpu: cpu::Features,
    ) -> Scalar<R> {
        mul(&sqr_rep::<REP>(a, cpu), b, cpu)
    }

    #[inline]
    fn sqr_mul_acc<const REP: LeakyWord>(acc: &mut Scalar<R>, b: &Scalar<R>, cpu: cpu::Features) {
        *acc = sqr_mul::<REP>(acc, b, cpu);
    }

    // This addition chain uses 253 squarings and 28 multiplications. Some of
    // the later additions overlap previously-added bits (i.e. they rely on
    // carries), so the exponent cannot be read off the windows directly.
    // Each `x_<hex>` variable holds `a` raised to the power `0x<hex>`.

    let b_1 = &a;

    let x_5 = sqr_mul::<2>(b_1, b_1, cpu); // 5 = 4 + 1
    let x_14 = sqr_rep::<2>(&x_5, cpu); // 20 = 5 * 4
    let x_19 = mul(&x_14, &x_5, cpu); // 25 = 20 + 5
    let x_32 = sqr(&x_19, cpu); // 50 = 25 * 2
    let x_65 = sqr_mul::<1>(&x_32, b_1, cpu); // 101 = 50 * 2 + 1
    let x_97 = mul(&x_65, &x_32, cpu); // 151 = 101 + 50
    let x_25c = sqr_rep::<2>(&x_97, cpu); // 604 = 151 * 4
    let x_2f3 = mul(&x_25c, &x_97, cpu); // 755 = 604 + 151
    let x_307 = mul(&x_2f3, &x_14, cpu); // 775 = 755 + 20
    let x_54f = mul(&x_2f3, &x_25c, cpu); // 1359 = 755 + 604
    let x_54f0 = sqr_rep::<4>(&x_54f, cpu); // 21744 = 1359 * 16
    let x_5555 = mul(&x_54f0, &x_65, cpu); // 21845 = 21744 + 101
    let x_57e3 = mul(&x_54f0, &x_2f3, cpu); // 22499 = 21744 + 755

    let ffff = sqr_mul::<1>(&x_5555, &x_5555, cpu); // 0xaaaa + 0x5555
    let ffffffff = sqr_mul::<{ 0 + 16 }>(&ffff, &ffff, cpu);

    // ffffffff00000000ffffffff
    let mut acc = sqr_mul::<{ 32 + 32 }>(&ffffffff, &ffffffff, cpu);

    // ffffffff00000000ffffffffffffffff
    sqr_mul_acc::<{ 0 + 32 }>(&mut acc, &ffffffff, cpu);

    // The rest of the exponent, in binary, is:
    //
    //    1011110011100110111110101010110110100111000101111001111010000100
    //    1111001110111001110010101100001011111100011000110010010101001111

    sqr_mul_acc::<11>(&mut acc, &x_54f, cpu);
    sqr_mul_acc::<5>(&mut acc, &x_307, cpu);
    sqr_mul_acc::<4>(&mut acc, &ffff, cpu);
    sqr_mul_acc::<15>(&mut acc, &x_5555, cpu);
    sqr_mul_acc::<5>(&mut acc, &x_307, cpu);
    sqr_mul_acc::<13>(&mut acc, &x_2f3, cpu);
    sqr_mul_acc::<7>(&mut acc, &x_65, cpu);
    sqr_mul_acc::<4>(&mut acc, &x_32, cpu);
    sqr_mul_acc::<8>(&mut acc, &x_2f3, cpu);
    sqr_mul_acc::<9>(&mut acc, &x_14, cpu);
    sqr_mul_acc::<6>(&mut acc, &x_57e3, cpu);
    sqr_mul_acc::<6>(&mut acc, &x_97, cpu);
    sqr_mul_acc::<14>(&mut acc, &x_57e3, cpu);
    sqr_mul_acc::<8>(&mut acc, &x_19, cpu);
    sqr_mul_acc::<13>(&mut acc, &x_54f, cpu);

    acc
}

// Returns `a` squared `rep` times.
fn scalar_sqr_rep(a: &Scalar<R>, rep: NonZero<LeakyWord>, cpu: cpu::Features) -> Scalar<R> {
    let mut r = Scalar::zero();
    let _ = imp::scalar_sqr_rep_mont(
        prefix_mut(&mut r.limbs).into(),
        prefix(&a.limbs),
        rep,
        cpu.get_feature(),
    );
    r
}

fn p256_mul_mont(a: &elem::Limbs, b: &elem::Limbs, cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::elem_mul_mont(
        prefix_mut(&mut r).into(),
        prefix(a),
        prefix(b),
        cpu.get_feature(),
    );
    r
}

fn p256_sqr_mont(a: &elem::Limbs, cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::elem_sqr_mont(prefix_mut(&mut r).into(), prefix(a), cpu.get_feature());
    r
}

fn p256_scalar_mul_mont(a: &elem::Limbs, b: &elem::Limbs, cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::scalar_mul_mont(
        prefix_mut(&mut r).into(),
        prefix(a),
        prefix(b),
        cpu.get_feature(),
    );
    r
}

fn p256_point_add(a: &Point, b: &Point, cpu: cpu::Features) -> Point {
    let mut r = Point::new_at_infinity();
    let _ = imp::point_add(
        prefix_chunks_mut(&mut r.xyz).into(),
        prefix_chunks(&a.xyz),
        prefix_chunks(&b.xyz),
        cpu.get_feature(),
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
            point_mul_base_vartime,
            test_vector_file!("p256_point_mul_base_tests.txt"),
        );
    }
}
