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
    *,
};
use crate::{cpu::GetFeature as _, ec::p256 as imp, polyfill::slots::Storage};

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
    let mut storage = Storage::new();
    let mut r = Elem::zero();
    let _ = imp::elem_inv_squared_mont(
        prefix_mut(&mut r.limbs).into(),
        &mut storage,
        prefix(&a.limbs),
        q.cpu().get_feature(),
    );
    r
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
    let mut storage = Storage::new();
    let mut r = Scalar::zero();
    let _ = imp::scalar_inv_mont(
        prefix_mut(&mut r.limbs).into(),
        &mut storage,
        prefix(&a.limbs),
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
