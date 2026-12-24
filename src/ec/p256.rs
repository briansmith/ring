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
    polyfill::uninit::Uninit,
};
use cfg_if::cfg_if;
use core::num::NonZero;

pub const NUM_LIMBS: usize = 256 / LIMB_BITS;
const _: () = assert!(NUM_LIMBS * LIMB_BITS == 256);

pub type Limbs = [Limb; NUM_LIMBS];

pub fn point_mul_base<'r>(mut r: Uninit<'r, [Limbs; 3]>, g_scalar: &Limbs) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_mul_base(r: *mut [Limbs; 3], g_scalar: *const Limbs);
    }
    unsafe {
        p256_point_mul_base(r.as_mut_ptr(), g_scalar);
        r.assume_init()
    }
}

pub fn point_mul<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    p_scalar: &Limbs,
    [p_x, p_y]: [&Limbs; 2],
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_mul(
            r: *mut [Limbs; 3],
            p_scalar: *const Limbs,
            p_x: *const Limbs,
            p_y: *const Limbs,
        );
    }
    unsafe {
        p256_point_mul(r.as_mut_ptr(), p_scalar, p_x, p_y);
        r.assume_init()
    }
}

pub fn point_mul_base_vartime<'r>(
    r: Uninit<'r, [Limbs; 3]>,
    g_scalar: &Limbs,
) -> &'r mut [Limbs; 3] {
    cfg_if! {
        if #[cfg(any(all(target_arch = "aarch64", target_endian = "little"),
                     target_arch = "x86_64"))] {
            prefixed_extern! {
                unsafe fn p256_point_mul_base_vartime(
                    r: *mut [Limbs; 3],
                    g_scalar: *const Limbs,
                );
            }
            let mut r = r;
            unsafe {
                p256_point_mul_base_vartime(r.as_mut_ptr(), g_scalar);
                r.assume_init()
            }
        } else {
            point_mul_base(r, g_scalar)
        }
    }
}

pub fn point_add<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    b: &[Limbs; 3],
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_add(
            r: *mut [Limbs; 3],
            a: *const [Limbs; 3],
            b: *const [Limbs; 3],
        );
    }
    unsafe {
        p256_point_add(r.as_mut_ptr(), a, b);
        r.assume_init()
    }
}

#[cfg(test)]
pub fn point_add_affine<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    b: &[Limbs; 2],
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_add_affine(
            r: *mut [Limbs; 3],
            a: *const [Limbs; 3],
            b: *const [Limbs; 2],
        );
    }
    unsafe {
        p256_point_add_affine(r.as_mut_ptr(), a, b);
        r.assume_init()
    }
}

#[cfg(test)]
pub fn point_double<'r>(mut r: Uninit<'r, [Limbs; 3]>, a: &[Limbs; 3]) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_double(r: *mut [Limbs; 3], a: *const [Limbs; 3]);
    }
    unsafe {
        p256_point_double(r.as_mut_ptr(), a);
        r.assume_init()
    }
}

pub fn scalar_mul_mont<'r>(mut r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
    prefixed_extern! {
        // `r` may alias `a` and/or `b`.
        unsafe fn p256_scalar_mul_mont(r: *mut Limbs, a: *const Limbs, b: *const Limbs);
    }
    unsafe {
        p256_scalar_mul_mont(r.as_mut_ptr(), a, b);
        r.assume_init()
    }
}

/// Writes `a` squared `rep` times.
pub fn scalar_sqr_rep_mont<'r>(
    mut r: Uninit<'r, Limbs>,
    a: &Limbs,
    rep: NonZero<LeakyWord>,
) -> &'r mut Limbs {
    const _: () = assert!(size_of::<LeakyWord>() == size_of::<Limb>());
    prefixed_extern! {
        unsafe fn p256_scalar_sqr_rep_mont(
            r: *mut Limbs,
            a: *const Limbs,
            rep: NonZero<LeakyWord>,
        );
    }
    unsafe {
        p256_scalar_sqr_rep_mont(r.as_mut_ptr(), a, rep);
        r.assume_init()
    }
}

pub fn elem_mul_mont<'r>(mut r: Uninit<'r, Limbs>, a: &Limbs, b: &Limbs) -> &'r mut Limbs {
    prefixed_extern! {
        // `r` may alias `a` and/or `b`.
        unsafe fn p256_mul_mont(r: *mut Limbs, a: *const Limbs, b: *const Limbs);
    }
    unsafe {
        p256_mul_mont(r.as_mut_ptr(), a, b);
        r.assume_init()
    }
}

pub fn elem_sqr_mont<'r>(mut r: Uninit<'r, Limbs>, a: &Limbs) -> &'r mut Limbs {
    prefixed_extern! {
        // `r` may alias `a`.
        unsafe fn p256_sqr_mont(r: *mut Limbs, a: *const Limbs);
    }
    unsafe {
        p256_sqr_mont(r.as_mut_ptr(), a);
        r.assume_init()
    }
}
