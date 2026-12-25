// Copyright 2026 Brian Smith.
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

//! Explicitly allocated storage for the intermediate values of a computation
//! such as an addition chain.
//!
//! A `Storage<T, N>` is `N` uninitialized slots. A free slot is an
//! `Uninit<T>`, which can only be written, and writing it gives a `&mut T` to
//! the value, so:
//!
//! * a value is always initialized, since the only way to get one is to write
//!   a slot; and
//! * a slot can't be written while a value in it is still used, since the only
//!   way to get the slot back is to give up the value: `Uninit::from(value)`.
//!
//! The caller chooses which slot each value goes into, so values that are not
//! alive at the same time can share a slot, and the storage holds only as many
//! values as are alive at once. The compiler checks the choice: a value whose
//! slot was given up can't be read.

#![forbid(unsafe_code)]

use super::uninit::Uninit;
use crate::bb::LeakyWord;
use core::{mem::MaybeUninit, num::NonZero};

/// `N` slots, each of which holds no value until it is written.
pub struct Storage<T, const N: usize>([MaybeUninit<T>; N]);

impl<T, const N: usize> Storage<T, N> {
    #[inline]
    pub const fn new() -> Self {
        Self([const { MaybeUninit::uninit() }; N])
    }

    /// The slots, for destructuring: `let [s_0, s_1] = storage.slots();`.
    #[inline]
    pub fn slots(&mut self) -> [Uninit<'_, T>; N] {
        self.0.each_mut().map(Uninit::from)
    }
}

/// Applies `f` to `a` `rep` times: `f(f(...f(a)))`. Returns the result and the
/// slot that is free afterwards.
///
/// No application writes the place it reads: the first writes `out`, and the
/// rest alternate between `tmp` and `out`.
#[inline]
pub fn write_repeated<'s, T>(
    out: Uninit<'s, T>,
    tmp: Uninit<'s, T>,
    a: &T,
    rep: NonZero<LeakyWord>,
    f: impl for<'r> Fn(Uninit<'r, T>, &T) -> &'r mut T,
) -> (&'s mut T, Uninit<'s, T>) {
    let mut acc = f(out, a);
    let mut free = tmp;
    for _ in 1..rep.get() {
        (acc, free) = step(acc, free, &f);
    }
    (acc, free)
}

/// Applies `f` to `acc` `rep` times, reusing the slot of `acc`. Returns the
/// result and the slot that is free afterwards.
///
/// No application writes the place it reads: they alternate between `tmp` and
/// the slot of `acc`.
#[inline]
pub fn rewrite_repeated<'s, T>(
    acc: &'s mut T,
    tmp: Uninit<'s, T>,
    rep: NonZero<LeakyWord>,
    f: impl for<'r> Fn(Uninit<'r, T>, &T) -> &'r mut T,
) -> (&'s mut T, Uninit<'s, T>) {
    let (mut acc, mut free) = (acc, tmp);
    for _ in 0..rep.get() {
        (acc, free) = step(acc, free, &f);
    }
    (acc, free)
}

// Writes `f(acc)` to `free`, which frees the slot of `acc`.
#[inline]
fn step<'s, T>(
    acc: &'s mut T,
    free: Uninit<'s, T>,
    f: &impl for<'r> Fn(Uninit<'r, T>, &T) -> &'r mut T,
) -> (&'s mut T, Uninit<'s, T>) {
    let next = f(free, acc);
    (next, Uninit::from(acc))
}
