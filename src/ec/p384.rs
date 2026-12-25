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
use core::num::NonZero;

pub const NUM_LIMBS: usize = 384 / LIMB_BITS;
const _: () = assert!(NUM_LIMBS * LIMB_BITS == 384);

pub type Limbs = [Limb; NUM_LIMBS];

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

/// Writes `a**-1 (mod n)`, or zero if `a` is zero. `a` and the result are
/// Montgomery-encoded. The intermediate values are written to `storage`.
pub fn scalar_inv_mont<'r>(
    r: Uninit<'r, Limbs>,
    storage: &mut Storage<Limbs, 12>,
    a: &Limbs,
) -> &'r mut Limbs {
    // Calculate the modular inverse of scalar |a| using Fermat's Little
    // Theorem:
    //
    //    a**-1 (mod n) == a**(n - 2) (mod n)
    //
    // The exponent (n - 2) is:
    //
    //    0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
    //      581a0db248b0a77aecec196accc52971

    // `a` squared `REP` times, then multiplied by `b`. The first squaring is
    // written to `out`. Returns the result and the slot that is free
    // afterwards.
    #[inline]
    fn sqr_mul<'s, const REP: LeakyWord>(
        out: Uninit<'s, Limbs>,
        tmp: Uninit<'s, Limbs>,
        a: &Limbs,
        b: &Limbs,
    ) -> (&'s mut Limbs, Uninit<'s, Limbs>) {
        let rep = const { NonZero::new(REP).unwrap() };
        let (t, free) = slots::write_repeated(out, tmp, a, rep, scalar_sqr_mont);
        let r = scalar_mul_mont(free, t, b);
        (r, t.into())
    }

    // Like `sqr_mul`, but the result replaces `acc`.
    #[inline]
    fn sqr_mul_acc<'s, const REP: LeakyWord>(
        acc: &'s mut Limbs,
        tmp: Uninit<'s, Limbs>,
        b: &Limbs,
    ) -> (&'s mut Limbs, Uninit<'s, Limbs>) {
        let rep = const { NonZero::new(REP).unwrap() };
        let (t, free) = slots::rewrite_repeated(acc, tmp, rep, scalar_sqr_mont);
        let r = scalar_mul_mont(free, t, b);
        (r, t.into())
    }

    let sqr = scalar_sqr_mont;
    let mul = scalar_mul_mont;

    let [s_0, s_1, s_2, s_3, s_4, s_5, s_6, s_7, s_8, s_9, s_10, t] = storage.slots();

    let b_1 = a;

    let b_10 = sqr(s_0, b_1); // 2
    let b_100 = sqr(s_1, b_10); // 4
    let b_101 = mul(s_2, b_1, b_100); // 5
    let b_111 = mul(b_100.into(), b_101, b_10); // 7
    let b_1001 = mul(s_3, b_111, b_10); // 9
    let b_1011 = mul(s_4, b_1001, b_10); // 11
    let b_1101 = mul(s_5, b_1011, b_10); // 13
    let b_10110 = sqr(s_6, b_1011); // 22
    let b_10111 = mul(s_7, b_10110, b_1); // 23 = 22 + 1
    let b_11001 = mul(s_8, b_10111, b_10); // 25 = 23 + 2
    let b_11011 = mul(s_9, b_11001, b_10); // 27 = 25 + 2
    let b_110001 = mul(b_10.into(), b_11011, b_10110); // 49

    // ffffffffffffffffffffffffffffffffffffffffffffffff
    let (x6, t) = sqr_mul::<1>(b_10110.into(), t, b_11001, b_1101); // 63
    let (x12, t) = sqr_mul::<6>(s_10, t, x6, x6);
    let (x24, t) = sqr_mul::<12>(x6.into(), t, x12, x12);
    let (x48, t) = sqr_mul::<24>(x12.into(), t, x24, x24);
    let (x96, t) = sqr_mul::<48>(x24.into(), t, x48, x48);
    let (acc, t) = sqr_mul::<96>(x48.into(), t, x96, x96);

    // The rest of the exponent, in binary, is:
    //
    //    1100011101100011010011011000000111110100001101110010110111011111
    //    0101100000011010000011011011001001001000101100001010011101111010
    //    1110110011101100000110010110101011001100110001010010100101110001

    let (acc, t) = sqr_mul_acc::<{ 0 + 6 }>(acc, t, b_110001);
    let (acc, t) = sqr_mul_acc::<{ 0 + 5 }>(acc, t, b_11011);
    let (acc, t) = sqr_mul_acc::<{ 3 + 4 }>(acc, t, b_1101);
    let (acc, t) = sqr_mul_acc::<{ 2 + 5 }>(acc, t, b_11011);
    let (acc, t) = sqr_mul_acc::<{ 6 + 3 }>(acc, t, b_111);
    let (acc, t) = sqr_mul_acc::<4>(acc, t, b_1101);
    let (acc, t) = sqr_mul_acc::<{ 4 + 5 }>(acc, t, b_11011);
    let (acc, t) = sqr_mul_acc::<4>(acc, t, b_1001);
    let (acc, t) = sqr_mul_acc::<{ 1 + 5 }>(acc, t, b_11011);
    let (acc, t) = sqr_mul_acc::<4>(acc, t, b_1011);
    let (acc, t) = sqr_mul_acc::<3>(acc, t, b_111);
    let (acc, t) = sqr_mul_acc::<{ 1 + 4 }>(acc, t, b_1011);
    let (acc, t) = sqr_mul_acc::<{ 6 + 4 }>(acc, t, b_1101);
    let (acc, t) = sqr_mul_acc::<{ 5 + 5 }>(acc, t, b_11011);
    let (acc, t) = sqr_mul_acc::<{ 1 + 5 }>(acc, t, b_11001);
    let (acc, t) = sqr_mul_acc::<{ 2 + 4 }>(acc, t, b_1001);
    let (acc, t) = sqr_mul_acc::<{ 3 + 4 }>(acc, t, b_1011);
    let (acc, t) = sqr_mul_acc::<{ 4 + 3 }>(acc, t, b_101);
    let (acc, t) = sqr_mul_acc::<{ 2 + 3 }>(acc, t, b_111);
    let (acc, t) = sqr_mul_acc::<{ 1 + 3 }>(acc, t, b_111);
    let (acc, t) = sqr_mul_acc::<{ 0 + 3 }>(acc, t, b_101);
    let (acc, t) = sqr_mul_acc::<{ 1 + 3 }>(acc, t, b_111);
    let (acc, t) = sqr_mul_acc::<{ 1 + 5 }>(acc, t, b_11001);
    let (acc, t) = sqr_mul_acc::<{ 0 + 5 }>(acc, t, b_11011);
    let (acc, t) = sqr_mul_acc::<{ 5 + 5 }>(acc, t, b_11001);
    let (acc, t) = sqr_mul_acc::<{ 1 + 4 }>(acc, t, b_1101);
    let (acc, t) = sqr_mul_acc::<{ 1 + 4 }>(acc, t, b_1011);
    let (acc, t) = sqr_mul_acc::<{ 2 + 5 }>(acc, t, b_11001);
    let (acc, t) = sqr_mul_acc::<{ 0 + 1 }>(acc, t, b_1);
    let (acc, t) = sqr_mul_acc::<{ 3 + 3 }>(acc, t, b_101);
    let (acc, t) = sqr_mul_acc::<{ 2 + 3 }>(acc, t, b_101);
    let (acc, t) = sqr_mul_acc::<{ 2 + 5 }>(acc, t, b_10111);
    let rep = const { NonZero::new(3 + 1).unwrap() };
    let (acc, _) = slots::rewrite_repeated(acc, t, rep, scalar_sqr_mont);
    scalar_mul_mont(r, acc, b_1)
}

pub fn scalar_mul_mont<'r>(mut r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
    prefixed_extern! {
        unsafe fn p384_scalar_mul_mont(r: Uninit<Limbs>, a: &Limbs, b: &Limbs);
    }
    unsafe {
        p384_scalar_mul_mont(r.reborrow_mut(), a, b);
        r.assume_init()
    }
}

// XXX: Inefficient. TODO: Make a dedicated squaring routine.
pub fn scalar_sqr_mont<'r>(r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
    scalar_mul_mont(r, a, a)
}

/// Writes `a**-2 (mod q)`, or zero if `a` is zero. `a` and the result are
/// Montgomery-encoded. The intermediate values are written to `storage`.
pub fn elem_inv_squared_mont<'r>(
    r: Uninit<'r, Limbs>,
    storage: &mut Storage<Limbs, 6>,
    a: &Limbs,
) -> &'r mut Limbs {
    // Calculate a**-2 (mod q) == a**(q - 3) (mod q)
    //
    // The exponent (q - 3) is:
    //
    //    0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
    //      ffffffff0000000000000000fffffffc

    // `a` squared `REP` times, then multiplied by `b`. The first squaring is
    // written to `out`. Returns the result and the slot that is free
    // afterwards.
    #[inline]
    fn sqr_mul<'s, const REP: LeakyWord>(
        out: Uninit<'s, Limbs>,
        tmp: Uninit<'s, Limbs>,
        a: &Limbs,
        b: &Limbs,
    ) -> (&'s mut Limbs, Uninit<'s, Limbs>) {
        let rep = const { NonZero::new(REP).unwrap() };
        let (t, free) = slots::write_repeated(out, tmp, a, rep, elem_sqr_mont);
        let r = elem_mul_mont(free, t, b);
        (r, t.into())
    }

    // Like `sqr_mul`, but the result replaces `acc`.
    #[inline]
    fn sqr_mul_acc<'s, const REP: LeakyWord>(
        acc: &'s mut Limbs,
        tmp: Uninit<'s, Limbs>,
        b: &Limbs,
    ) -> (&'s mut Limbs, Uninit<'s, Limbs>) {
        let rep = const { NonZero::new(REP).unwrap() };
        let (t, free) = slots::rewrite_repeated(acc, tmp, rep, elem_sqr_mont);
        let r = elem_mul_mont(free, t, b);
        (r, t.into())
    }

    let [s_0, s_1, s_2, s_3, s_4, t] = storage.slots();

    let b_1 = a;
    let (b_11, t) = sqr_mul::<1>(s_0, t, b_1, b_1);
    let (b_111, t) = sqr_mul::<1>(s_1, t, b_11, b_1);
    let (f_11, t) = sqr_mul::<3>(s_2, t, b_111, b_111);
    let (fff, t) = sqr_mul::<6>(s_3, t, f_11, f_11);
    let (fff_111, t) = sqr_mul::<3>(f_11.into(), t, fff, b_111);
    let (fffffff_11, t) = sqr_mul::<15>(b_111.into(), t, fff_111, fff_111);

    let (fffffffffffffff, t) = sqr_mul::<30>(fff.into(), t, fffffff_11, fffffff_11);

    let (ffffffffffffffffffffffffffffff, t) =
        sqr_mul::<60>(s_4, t, fffffffffffffff, fffffffffffffff);

    // ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    let (acc, t) = sqr_mul::<120>(
        fffffffffffffff.into(),
        t,
        ffffffffffffffffffffffffffffff,
        ffffffffffffffffffffffffffffff,
    );

    // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff_111
    let (acc, t) = sqr_mul_acc::<15>(acc, t, fff_111);

    // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
    let (acc, t) = sqr_mul_acc::<{ 1 + 30 }>(acc, t, fffffff_11);
    let (acc, t) = sqr_mul_acc::<2>(acc, t, b_11);

    // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
    // 0000000000000000fffffff_11
    let (acc, t) = sqr_mul_acc::<{ 64 + 30 }>(acc, t, fffffff_11);

    // fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff
    // 0000000000000000fffffffc
    let acc = elem_sqr_mont(t, acc);
    elem_sqr_mont(r, acc)
}

pub fn elem_mul_mont<'r>(mut r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
    prefixed_extern! {
        unsafe fn p384_elem_mul_mont(r: Uninit<Limbs>, a: &Limbs, b: &Limbs);
    }
    unsafe {
        p384_elem_mul_mont(r.reborrow_mut(), a, b);
        r.assume_init()
    }
}

// XXX: Inefficient. TODO: Make a dedicated squaring routine.
pub fn elem_sqr_mont<'r>(r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
    elem_mul_mont(r, a, a)
}
