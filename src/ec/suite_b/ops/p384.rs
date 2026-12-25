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
use crate::ec::p384 as imp;

pub static COMMON_OPS: CommonOps = CommonOps {
    num_limbs: elem::NumLimbs::P384,

    q: PublicModulus {
        p: limbs_from_hex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        ),
        rr: PublicElem::from_hex(
            "10000000200000000fffffffe000000000000000200000000fffffffe00000001",
        ),
    },
    n: PublicElem::from_hex(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    ),

    a: PublicElem::from_hex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffbfffffffc0000000000000003fffffffc",
    ),
    b: PublicElem::from_hex(
        "cd08114b604fbff9b62b21f41f022094e3374bee94938ae277f2209b1920022ef729add87a4c32ec081188719d412dcc",
    ),

    elem_mul_mont: p384_elem_mul_mont,
    elem_sqr_mont: p384_elem_sqr_mont,
};

pub(super) static GENERATOR: (PublicElem<R>, PublicElem<R>) = (
    PublicElem::from_hex(
        "4d3aadc2299e1513812ff723614ede2b6454868459a30eff879c3afc541b4d6e20e378e2a0d6ce383dd0756649c0b528",
    ),
    PublicElem::from_hex(
        "2b78abc25a15c5e9dd8002263969a840c6c3521968f4ffd98bade7562e83b050a1bfa8bf7bb4a9ac23043dad4b03a4fe",
    ),
);

pub static PRIVATE_KEY_OPS: PrivateKeyOps = PrivateKeyOps {
    common: &COMMON_OPS,
    elem_inv_squared: p384_elem_inv_squared,
    point_mul_base_impl: p384_point_mul_base_impl,
    point_mul_impl: p384_point_mul_impl,
    point_add_jacobian_impl: p384_point_add,
};

fn p384_elem_inv_squared(q: &Modulus<Q>, a: &Elem<R>) -> Elem<R> {
    // Calculate a**-2 (mod q) == a**(q - 3) (mod q)
    //
    // The exponent (q - 3) is:
    //
    //    0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
    //      ffffffff0000000000000000fffffffc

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

    let fffffffffffffff = sqr_mul::<30>(q, &fffffff_11, &fffffff_11);

    let ffffffffffffffffffffffffffffff = sqr_mul::<60>(q, &fffffffffffffff, &fffffffffffffff);

    // ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    let mut acc = sqr_mul::<120>(
        q,
        &ffffffffffffffffffffffffffffff,
        &ffffffffffffffffffffffffffffff,
    );

    // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_111
    sqr_mul_acc::<15>(q, &mut acc, &fff_111);

    // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
    sqr_mul_acc::<{ 1 + 30 }>(q, &mut acc, &fffffff_11);
    sqr_mul_acc::<2>(q, &mut acc, &b_11);

    // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
    // 0000000000000000fffffff_11
    sqr_mul_acc::<{ 64 + 30 }>(q, &mut acc, &fffffff_11);

    // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
    // 0000000000000000fffffffc
    q.elem_squared(&q.elem_squared(&acc))
}

fn p384_point_mul_base_impl(a: &Scalar, cpu: cpu::Features) -> Point {
    // XXX: Not efficient. TODO: Precompute multiples of the generator.
    let generator = (Elem::from(&GENERATOR.0), Elem::from(&GENERATOR.1));
    p384_point_mul_impl(a, &generator, cpu)
}

fn p384_point_mul_impl(
    p_scalar: &Scalar,
    (p_x, p_y): &(Elem<R>, Elem<R>),
    _cpu: cpu::Features,
) -> Point {
    let p_xy = [prefix(&p_x.limbs), prefix(&p_y.limbs)];
    let mut r = Point::new_at_infinity();
    let _ = imp::point_mul(
        prefix_chunks_mut(&mut r.xyz).into(),
        prefix(&p_scalar.limbs),
        p_xy,
    );
    r
}

pub static PUBLIC_KEY_OPS: PublicKeyOps = PublicKeyOps {
    common: &COMMON_OPS,
};

pub static SCALAR_OPS: ScalarOps = ScalarOps {
    common: &COMMON_OPS,
    scalar_mul_mont: p384_scalar_mul_mont,
};

pub static PUBLIC_SCALAR_OPS: PublicScalarOps = PublicScalarOps {
    scalar_ops: &SCALAR_OPS,
    public_key_ops: &PUBLIC_KEY_OPS,
    twin_mul: |g_scalar, p_scalar, p_xy, cpu| {
        twin_mul_inefficient(&PRIVATE_KEY_OPS, g_scalar, p_scalar, p_xy, cpu)
    },

    q_minus_n: PublicElem::from_hex("389cb27e0bc8d21fa7e5f24cb74f58851313e696333ad68c"),

    // TODO: Use an optimized variable-time implementation.
    scalar_inv_to_mont_vartime: |s, cpu| PRIVATE_SCALAR_OPS.scalar_inv_to_mont(s, cpu),
};

pub static PRIVATE_SCALAR_OPS: PrivateScalarOps = PrivateScalarOps {
    scalar_ops: &SCALAR_OPS,

    oneRR_mod_n: PublicScalar::from_hex(
        "c84ee012b39bf213fb05b7a28266895d40d49174aab1cc5bc3e483afcb82947ff3d81e5df1aa4192d319b2419b409a9",
    ),
    scalar_inv_to_mont: p384_scalar_inv_to_mont,
};

fn p384_scalar_inv_to_mont(a: Scalar<R>, cpu: cpu::Features) -> Scalar<R> {
    // Calculate the modular inverse of scalar |a| using Fermat's Little
    // Theorem:
    //
    //    a**-1 (mod n) == a**(n - 2) (mod n)
    //
    // The exponent (n - 2) is:
    //
    //    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
    //      581a0db248b0a77aecec196accc52971

    #[inline]
    fn mul(a: &Scalar<R>, b: &Scalar<R>, cpu: cpu::Features) -> Scalar<R> {
        mul_mont(p384_scalar_mul_mont, a, b, cpu)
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

    // This addition chain uses 379 squarings and 39 multiplications. Some of
    // the later additions overlap previously-added bits (i.e. they rely on
    // carries), so the exponent cannot be read off the windows directly.
    // Each `x_<hex>` variable holds `a` raised to the power `0x<hex>`.

    let b_1 = &a;

    let x_2 = sqr(b_1, cpu); // 2
    let x_3 = mul(&x_2, b_1, cpu); // 3 = 2 + 1
    let x_c = sqr_rep::<2>(&x_3, cpu); // 12 = 3 * 4
    let x_d = mul(&x_c, b_1, cpu); // 13 = 12 + 1
    let x_19 = mul(&x_d, &x_c, cpu); // 25 = 13 + 12
    let x_32 = sqr(&x_19, cpu); // 50 = 25 * 2
    let x_4b = mul(&x_32, &x_19, cpu); // 75 = 50 + 25
    let x_7d = mul(&x_4b, &x_32, cpu); // 125 = 75 + 50
    let x_12d = sqr_mul::<2>(&x_4b, b_1, cpu); // 301 = 75 * 4 + 1
    let x_25a = sqr(&x_12d, cpu); // 602 = 301 * 2
    let x_968 = sqr_rep::<2>(&x_25a, cpu); // 2408 = 602 * 4
    let x_bc2 = mul(&x_968, &x_25a, cpu); // 3010 = 2408 + 602
    let x_c3f = mul(&x_bc2, &x_7d, cpu); // 3135 = 3010 + 125
    let x_21e6 = sqr_mul::<1>(&x_c3f, &x_968, cpu); // 8678 = 3135 * 2 + 2408
    let x_8798 = sqr_rep::<2>(&x_21e6, cpu); // 34712 = 8678 * 4
    let x_93d7 = mul(&x_8798, &x_c3f, cpu); // 37847 = 34712 + 3135
    let x_11b6f = mul(&x_93d7, &x_8798, cpu); // 72559 = 37847 + 34712
    let x_36acb = sqr_mul::<2>(&x_93d7, &x_11b6f, cpu); // 223947 = 37847 * 4 + 72559
    let x_6d596 = sqr(&x_36acb, cpu); // 447894 = 223947 * 2
    let x_dab2c = sqr(&x_6d596, cpu); // 895788 = 447894 * 2
    let x_ec69b = mul(&x_dab2c, &x_11b6f, cpu); // 968347 = 895788 + 72559
    let x_1c71c7 = mul(&x_ec69b, &x_dab2c, cpu); // 1864135 = 968347 + 895788
    let x_e38e38 = sqr_rep::<3>(&x_1c71c7, cpu); // 14913080 = 1864135 * 8

    // ffffffffffffffffffffffffffffffffffffffffffffffff
    let x24 = mul(&x_e38e38, &x_1c71c7, cpu); // 0xffffff = 0xe38e38 + 0x1c71c7
    let x48 = sqr_mul::<24>(&x24, &x24, cpu);
    let x96 = sqr_mul::<48>(&x48, &x48, cpu);
    let mut acc = sqr_mul::<96>(&x96, &x96, cpu);

    // The rest of the exponent, in binary, is:
    //
    //    1100011101100011010011011000000111110100001101110010110111011111
    //    0101100000011010000011011011001001001000101100001010011101111010
    //    1110110011101100000110010110101011001100110001010010100101110001

    sqr_mul_acc::<2>(&mut acc, &x_3, cpu);
    sqr_mul_acc::<23>(&mut acc, &x_ec69b, cpu);
    sqr_mul_acc::<13>(&mut acc, &x_7d, cpu);
    sqr_mul_acc::<12>(&mut acc, &x_2, cpu);
    sqr_mul_acc::<11>(&mut acc, &x_6d596, cpu);
    sqr_mul_acc::<3>(&mut acc, &x_12d, cpu);
    sqr_mul_acc::<5>(&mut acc, &x_4b, cpu);
    sqr_mul_acc::<10>(&mut acc, &x_d, cpu);
    sqr_mul_acc::<24>(&mut acc, &x_6d596, cpu);
    sqr_mul_acc::<10>(&mut acc, &x_7d, cpu);
    sqr_mul_acc::<4>(&mut acc, &x_e38e38, cpu);
    sqr_mul_acc::<12>(&mut acc, &x_93d7, cpu);
    sqr_mul_acc::<6>(&mut acc, &x_ec69b, cpu);
    sqr_mul_acc::<8>(&mut acc, &x_11b6f, cpu);
    sqr_mul_acc::<4>(&mut acc, &x_4b, cpu);
    sqr_mul_acc::<6>(&mut acc, &x_968, cpu);
    sqr_mul_acc::<15>(&mut acc, &x_36acb, cpu);
    sqr_mul_acc::<7>(&mut acc, &x24, cpu);
    sqr_mul_acc::<9>(&mut acc, &x_d, cpu);
    sqr_mul_acc::<4>(&mut acc, &x_1c71c7, cpu);
    sqr_mul_acc::<4>(&mut acc, b_1, cpu);

    acc
}

// Returns `a` squared `rep` times.
fn scalar_sqr_rep(a: &Scalar<R>, rep: NonZero<LeakyWord>, cpu: cpu::Features) -> Scalar<R> {
    let mut r = mul_mont(p384_scalar_mul_mont, a, a, cpu);
    for _ in 1..rep.get() {
        r = mul_mont(p384_scalar_mul_mont, &r, &r, cpu);
    }
    r
}

fn p384_elem_mul_mont(a: &elem::Limbs, b: &elem::Limbs, _cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::elem_mul_mont(prefix_mut(&mut r).into(), prefix(a), prefix(b));
    r
}

fn p384_elem_sqr_mont(a: &elem::Limbs, _cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::elem_sqr_mont(prefix_mut(&mut r).into(), prefix(a));
    r
}

fn p384_scalar_mul_mont(a: &elem::Limbs, b: &elem::Limbs, _cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::scalar_mul_mont(prefix_mut(&mut r).into(), prefix(a), prefix(b));
    r
}

fn p384_point_add(a: &Point, b: &Point, _cpu: cpu::Features) -> Point {
    let mut r = Point::new_at_infinity();
    let _ = imp::point_add(
        prefix_chunks_mut(&mut r.xyz).into(),
        prefix_chunks(&a.xyz),
        prefix_chunks(&b.xyz),
    );
    r
}
