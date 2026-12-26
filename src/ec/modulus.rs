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

use crate::polyfill::uninit::Uninit;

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
}
