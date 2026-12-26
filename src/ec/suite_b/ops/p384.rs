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
use crate::{
    cpu::GetFeature as _,
    ec::modulus::{FieldOrder as _, GroupOrder as _, Modulus as _},
    ec::p384 as imp,
    polyfill::slots::Storage,
};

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
    let mut storage = Storage::new();
    let mut r = Elem::zero();
    *prefix_mut(&mut r.limbs) =
        *imp::Q(q.cpu().get_feature()).inv_squared(&mut storage, prefix(&a.limbs));
    r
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
    let mut storage = Storage::new();
    let mut r = Scalar::zero();
    *prefix_mut(&mut r.limbs) = *imp::N(cpu.get_feature()).inv(&mut storage, prefix(&a.limbs));
    r
}

fn p384_elem_mul_mont(a: &elem::Limbs, b: &elem::Limbs, cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::Q(cpu.get_feature()).mul(prefix_mut(&mut r).into(), prefix(a), prefix(b));
    r
}

fn p384_elem_sqr_mont(a: &elem::Limbs, cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::Q(cpu.get_feature()).sqr(prefix_mut(&mut r).into(), prefix(a));
    r
}

fn p384_scalar_mul_mont(a: &elem::Limbs, b: &elem::Limbs, cpu: cpu::Features) -> elem::Limbs {
    let mut r = [0; elem::NumLimbs::MAX];
    let _ = imp::N(cpu.get_feature()).mul(prefix_mut(&mut r).into(), prefix(a), prefix(b));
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
