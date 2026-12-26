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
//! A `Storage<T, N>` is `N` uninitialized slots. A `Slot<T>` can only be
//! written, through the `Uninit` that `Slot::uninit` returns, and the function
//! that writes it returns a reference to the value, so:
//!
//! * a value is always initialized, since the only way to get a reference to
//!   one is to write it first; and
//! * a slot can't be overwritten while its current value is still used, since
//!   `Slot::uninit` takes `&mut Slot<T>` and the value borrows the slot.
//!
//! The caller chooses which slot each value goes into, so values that are not
//! alive at the same time can share a slot, and the storage holds only as many
//! values as are alive at once. The compiler checks the choice: a slot that is
//! written again while its previous value is still read doesn't compile.

#![forbid(unsafe_code)]

use super::uninit::Uninit;
use crate::bb::LeakyWord;
use core::{mem::MaybeUninit, num::NonZero};

/// `N` slots, each of which holds no value until it is written.
pub struct Storage<T, const N: usize>([Slot<T>; N]);

// `T: Copy` because overwriting a slot doesn't drop its old value.
impl<T: Copy, const N: usize> Storage<T, N> {
    #[inline]
    pub const fn new() -> Self {
        Self([const { Slot(MaybeUninit::uninit()) }; N])
    }

    /// The slots, for destructuring: `let [s_0, s_1] = storage.slots();`.
    #[inline]
    pub fn slots(&mut self) -> &mut [Slot<T>; N] {
        &mut self.0
    }
}

/// A place for one value. There is no way to read it before it is written.
pub struct Slot<T>(MaybeUninit<T>);

impl<T> Slot<T> {
    /// The slot as the place for a function to write a value, replacing any
    /// earlier value.
    #[inline]
    pub fn uninit(&mut self) -> Uninit<'_, T> {
        Uninit::from(&mut self.0)
    }
}

/// Applies `f` to `a` `rep` times: `f(f(...f(a)))`. Returns a reference to the
/// result, which is in one of the two slots of `tmp`.
///
/// No application writes the place it reads: they alternate between the two
/// slots.
#[inline]
pub fn write_repeated<'s, T: Copy>(
    tmp: &'s mut [Slot<T>; 2],
    a: &T,
    rep: NonZero<LeakyWord>,
    f: impl for<'r> Fn(Uninit<'r, T>, &T) -> &'r mut T,
) -> &'s T {
    let [first, second] = tmp;
    let mut acc = f(first.uninit(), a);
    let mut free = second.uninit();
    for _ in 1..rep.get() {
        let next = f(free, acc);
        free = Uninit::from(acc);
        acc = next;
    }
    acc
}
