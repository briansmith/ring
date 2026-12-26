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

use super::modulus::Modulus;
use crate::{
    limb::{LIMB_BITS, Limb},
    polyfill::uninit::Uninit,
};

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

/// The group order.
#[derive(Clone, Copy)]
pub struct N;

impl Modulus for N {
    type Limbs = Limbs;

    fn mul<'r>(self, mut r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
        prefixed_extern! {
            unsafe fn p384_scalar_mul_mont(r: Uninit<Limbs>, a: &Limbs, b: &Limbs);
        }
        unsafe {
            p384_scalar_mul_mont(r.reborrow_mut(), a, b);
            r.assume_init()
        }
    }

    // XXX: Inefficient. TODO: Make a dedicated squaring routine.
    fn sqr<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
        self.mul(r, a, a)
    }
}

/// The field order.
#[derive(Clone, Copy)]
pub struct Q;

impl Modulus for Q {
    type Limbs = Limbs;

    fn mul<'r>(self, mut r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
        prefixed_extern! {
            unsafe fn p384_elem_mul_mont(r: Uninit<Limbs>, a: &Limbs, b: &Limbs);
        }
        unsafe {
            p384_elem_mul_mont(r.reborrow_mut(), a, b);
            r.assume_init()
        }
    }

    // XXX: Inefficient. TODO: Make a dedicated squaring routine.
    fn sqr<'r>(self, r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
        self.mul(r, a, a)
    }
}
