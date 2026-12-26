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
    arithmetic::{
        limbs_from_hex,
        montgomery::{self, ConstModulus},
    },
    limb::{LIMB_BITS, Limb},
    polyfill::{slots::Storage, uninit::Uninit},
};

pub const NUM_LIMBS: usize = 384 / LIMB_BITS;
const _: () = assert!(NUM_LIMBS * LIMB_BITS == 384);

pub type Limbs = [Limb; NUM_LIMBS];

pub type Cpu = montgomery::Cpu;

static Q_MODULUS: ConstModulus<NUM_LIMBS> = ConstModulus::new(limbs_from_hex(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
))
.unwrap();

static N_MODULUS: ConstModulus<NUM_LIMBS> = ConstModulus::new(limbs_from_hex(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
))
.unwrap();

pub fn point_mul<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    p_scalar: &Limbs,
    [p_x, p_y]: [&Limbs; 2],
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p384_point_mul(
            r: Uninit<[Limbs; 3]>,
            p_scalar: &Limbs,
            p_x: &Limbs,
            p_y: &Limbs,
        );
    }
    unsafe {
        p384_point_mul(r.reborrow_mut(), p_scalar, p_x, p_y);
        r.assume_init()
    }
}

pub fn point_add<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    b: &[Limbs; 3],
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p384_point_add(
            r: Uninit<[Limbs; 3]>,
            a: &[Limbs; 3],
            b: &[Limbs; 3],
        );
    }
    unsafe {
        p384_point_add(r.reborrow_mut(), a, b);
        r.assume_init()
    }
}

#[cfg(test)]
pub fn point_double<'r>(mut r: Uninit<'r, [Limbs; 3]>, a: &[Limbs; 3]) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p384_point_double(r: Uninit<[Limbs; 3]>, a: &[Limbs; 3]);
    }
    unsafe {
        p384_point_double(r.reborrow_mut(), a);
        r.assume_init()
    }
}

/// The group order, with the CPU features to use.
#[derive(Clone, Copy)]
pub struct N(pub Option<Cpu>);

impl Modulus for N {
    type Limbs = Limbs;

    fn mul<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
        let Self(cpu) = self;
        N_MODULUS.mul_mont(r, a, b, cpu)
    }

    fn sqr<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
        let Self(cpu) = self;
        N_MODULUS.sqr_mont(r, a, cpu)
    }
}

impl GroupOrder for N {
    type InvStorage = Storage<Limbs, 13>;

    fn inv<'s>(self, storage: &'s mut Self::InvStorage, a: &Limbs) -> &'s Limbs {
        // Calculate the modular inverse of scalar |a| using Fermat's Little
        // Theorem:
        //
        //    a**-1 (mod n) == a**(n - 2) (mod n)
        //
        // The exponent (n - 2) is:
        //
        //    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
        //      581a0db248b0a77aecec196accc52971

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
            t @ ..,
        ] = storage.slots();

        let b_1 = a;

        let b_10 = n.sqr(s_0.uninit(), b_1); // 2
        let b_100 = n.sqr(s_1.uninit(), b_10); // 4
        let b_101 = n.mul(s_2.uninit(), b_1, b_100); // 5
        let b_111 = n.mul(s_1.uninit(), b_101, b_10); // 7
        let b_1001 = n.mul(s_3.uninit(), b_111, b_10); // 9
        let b_1011 = n.mul(s_4.uninit(), b_1001, b_10); // 11
        let b_1101 = n.mul(s_5.uninit(), b_1011, b_10); // 13
        let b_10110 = n.sqr(s_6.uninit(), b_1011); // 22
        let b_10111 = n.mul(s_7.uninit(), b_10110, b_1); // 23 = 22 + 1
        let b_11001 = n.mul(s_8.uninit(), b_10111, b_10); // 25 = 23 + 2
        let b_11011 = n.mul(s_9.uninit(), b_11001, b_10); // 27 = 25 + 2
        let b_110001 = n.mul(s_0.uninit(), b_11011, b_10110); // 49

        // ffffffffffffffffffffffffffffffffffffffffffffffff
        let x6 = n.sqr_mul::<1>(s_6, t, b_11001, b_1101); // 63
        let x12 = n.sqr_mul::<6>(s_10, t, x6, x6);
        let x24 = n.sqr_mul::<12>(s_6, t, x12, x12);
        let x48 = n.sqr_mul::<24>(s_10, t, x24, x24);
        let x96 = n.sqr_mul::<48>(s_6, t, x48, x48);
        let acc = n.sqr_mul::<96>(s_10, t, x96, x96);

        // The rest of the exponent, in binary, is:
        //
        //    1100011101100011010011011000000111110100001101110010110111011111
        //    0101100000011010000011011011001001001000101100001010011101111010
        //    1110110011101100000110010110101011001100110001010010100101110001

        let acc = n.sqr_mul::<{ 0 + 6 }>(s_6, t, acc, b_110001);
        let acc = n.sqr_mul::<{ 0 + 5 }>(s_0, t, acc, b_11011);
        let acc = n.sqr_mul::<{ 3 + 4 }>(s_6, t, acc, b_1101);
        let acc = n.sqr_mul::<{ 2 + 5 }>(s_0, t, acc, b_11011);
        let acc = n.sqr_mul::<{ 6 + 3 }>(s_6, t, acc, b_111);
        let acc = n.sqr_mul::<4>(s_0, t, acc, b_1101);
        let acc = n.sqr_mul::<{ 4 + 5 }>(s_6, t, acc, b_11011);
        let acc = n.sqr_mul::<4>(s_0, t, acc, b_1001);
        let acc = n.sqr_mul::<{ 1 + 5 }>(s_6, t, acc, b_11011);
        let acc = n.sqr_mul::<4>(s_0, t, acc, b_1011);
        let acc = n.sqr_mul::<3>(s_6, t, acc, b_111);
        let acc = n.sqr_mul::<{ 1 + 4 }>(s_0, t, acc, b_1011);
        let acc = n.sqr_mul::<{ 6 + 4 }>(s_6, t, acc, b_1101);
        let acc = n.sqr_mul::<{ 5 + 5 }>(s_0, t, acc, b_11011);
        let acc = n.sqr_mul::<{ 1 + 5 }>(s_6, t, acc, b_11001);
        let acc = n.sqr_mul::<{ 2 + 4 }>(s_0, t, acc, b_1001);
        let acc = n.sqr_mul::<{ 3 + 4 }>(s_3, t, acc, b_1011);
        let acc = n.sqr_mul::<{ 4 + 3 }>(s_0, t, acc, b_101);
        let acc = n.sqr_mul::<{ 2 + 3 }>(s_3, t, acc, b_111);
        let acc = n.sqr_mul::<{ 1 + 3 }>(s_0, t, acc, b_111);
        let acc = n.sqr_mul::<{ 0 + 3 }>(s_3, t, acc, b_101);
        let acc = n.sqr_mul::<{ 1 + 3 }>(s_0, t, acc, b_111);
        let acc = n.sqr_mul::<{ 1 + 5 }>(s_1, t, acc, b_11001);
        let acc = n.sqr_mul::<{ 0 + 5 }>(s_0, t, acc, b_11011);
        let acc = n.sqr_mul::<{ 5 + 5 }>(s_1, t, acc, b_11001);
        let acc = n.sqr_mul::<{ 1 + 4 }>(s_0, t, acc, b_1101);
        let acc = n.sqr_mul::<{ 1 + 4 }>(s_1, t, acc, b_1011);
        let acc = n.sqr_mul::<{ 2 + 5 }>(s_0, t, acc, b_11001);
        let acc = n.sqr_mul::<{ 0 + 1 }>(s_1, t, acc, b_1);
        let acc = n.sqr_mul::<{ 3 + 3 }>(s_0, t, acc, b_101);
        let acc = n.sqr_mul::<{ 2 + 3 }>(s_1, t, acc, b_101);
        let acc = n.sqr_mul::<{ 2 + 5 }>(s_0, t, acc, b_10111);
        n.sqr_mul::<{ 3 + 1 }>(s_1, t, acc, b_1)
    }
}

/// The field order, with the CPU features to use.
#[derive(Clone, Copy)]
pub struct Q(pub Option<Cpu>);

impl Modulus for Q {
    type Limbs = Limbs;

    fn mul<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
        let Self(cpu) = self;
        Q_MODULUS.mul_mont(r, a, b, cpu)
    }

    fn sqr<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
        let Self(cpu) = self;
        Q_MODULUS.sqr_mont(r, a, cpu)
    }
}

impl FieldOrder for Q {
    type InvStorage = Storage<Limbs, 7>;

    fn inv_squared<'s>(self, storage: &'s mut Self::InvStorage, a: &Limbs) -> &'s Limbs {
        // Calculate a**-2 (mod q) == a**(q - 3) (mod q)
        //
        // The exponent (q - 3) is:
        //
        //    0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
        //      ffffffff0000000000000000fffffffc

        let q = self;

        let [s_0, s_1, s_2, s_3, s_4, t @ ..] = storage.slots();

        let b_1 = a;
        let b_11 = q.sqr_mul::<1>(s_0, t, b_1, b_1);
        let b_111 = q.sqr_mul::<1>(s_1, t, b_11, b_1);
        let f_11 = q.sqr_mul::<3>(s_2, t, b_111, b_111);
        let fff = q.sqr_mul::<6>(s_3, t, f_11, f_11);
        let fff_111 = q.sqr_mul::<3>(s_2, t, fff, b_111);
        let fffffff_11 = q.sqr_mul::<15>(s_1, t, fff_111, fff_111);

        let fffffffffffffff = q.sqr_mul::<30>(s_3, t, fffffff_11, fffffff_11);

        let ffffffffffffffffffffffffffffff =
            q.sqr_mul::<60>(s_4, t, fffffffffffffff, fffffffffffffff);

        // ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
        let acc = q.sqr_mul::<120>(
            s_3,
            t,
            ffffffffffffffffffffffffffffff,
            ffffffffffffffffffffffffffffff,
        );

        // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_111
        let acc = q.sqr_mul::<15>(s_4, t, acc, fff_111);

        // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
        let acc = q.sqr_mul::<{ 1 + 30 }>(s_2, t, acc, fffffff_11);
        let acc = q.sqr_mul::<2>(s_3, t, acc, b_11);

        // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
        // 0000000000000000fffffff_11
        let acc = q.sqr_mul::<{ 64 + 30 }>(s_0, t, acc, fffffff_11);

        // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
        // 0000000000000000fffffffc
        q.sqr_rep::<2>(t, acc)
    }
}
