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

//! Montgomery multiplication and squaring modulo a curve's field order or
//! group order.

use crate::{
    bb::LeakyWord,
    polyfill::{
        slots::{self, Slot},
        uninit::Uninit,
    },
};
use core::num::NonZero;

/// A modulus, together with the CPU features that arithmetic modulo it
/// dispatches on. The values are Montgomery-encoded and of type `Limbs`.
pub trait Modulus: Copy {
    type Limbs: Copy;

    /// r = a * b.
    fn mul<'r>(
        self,
        r: Uninit<'r, Self::Limbs>,
        a: &Self::Limbs,
        b: &Self::Limbs,
    ) -> &'r mut Self::Limbs;

    /// r = a**2.
    fn sqr<'r>(self, r: Uninit<'r, Self::Limbs>, a: &Self::Limbs) -> &'r mut Self::Limbs;

    /// `a` squared `REP` times in `tmp`.
    #[inline]
    fn sqr_rep<'s, const REP: LeakyWord>(
        self,
        tmp: &'s mut [Slot<Self::Limbs>; 2],
        a: &Self::Limbs,
    ) -> &'s Self::Limbs {
        let rep = const { NonZero::new(REP).unwrap() }; // const NonZero
        self.sqr_rep_(tmp, a, rep)
    }

    // Not inlined so that there is one copy of the loop instead of an
    // unrolled copy for each use.
    #[inline(never)]
    fn sqr_rep_<'s>(
        self,
        tmp: &'s mut [Slot<Self::Limbs>; 2],
        a: &Self::Limbs,
        rep: NonZero<LeakyWord>,
    ) -> &'s Self::Limbs {
        slots::write_repeated(tmp, a, rep, |r, a| self.sqr(r, a))
    }

    /// `a` squared `REP` times in `tmp`, then multiplied by `b`.
    #[inline]
    fn sqr_mul<'s, const REP: LeakyWord>(
        self,
        r: &'s mut Slot<Self::Limbs>,
        tmp: &mut [Slot<Self::Limbs>; 2],
        a: &Self::Limbs,
        b: &Self::Limbs,
    ) -> &'s mut Self::Limbs {
        let t = self.sqr_rep::<REP>(tmp, a);
        self.mul(r.uninit(), t, b)
    }
}

/// The order of a curve's field.
pub trait FieldOrder: Modulus {
    type InvStorage;

    /// r = a**-2, or zero if `a` is zero.
    fn inv_squared<'s>(self, storage: &'s mut Self::InvStorage, a: &Self::Limbs)
    -> &'s Self::Limbs;
}

/// The order of a curve's group.
pub trait GroupOrder: Modulus {
    type InvStorage;

    /// r = a**-1, or zero if `a` is zero.
    fn inv<'s>(self, storage: &'s mut Self::InvStorage, a: &Self::Limbs) -> &'s Self::Limbs;
}
