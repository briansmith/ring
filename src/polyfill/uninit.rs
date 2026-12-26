use core::mem::MaybeUninit;

/// Like `&'target mut MaybeUninit<T>` without a non-`unsafe` way to write
/// `MaybeUninit::uninit()` into the value. This allows one to safely abstract
/// a function `f` across an output buffer `out` of types `&mut T` or
/// since the caller can now assume that `f` won't write `MaybeUninit::uninit()`
/// to `out`.
#[repr(transparent)]
pub struct Uninit<'target, T> {
    target: &'target mut MaybeUninit<T>,
}

impl<'target, T> From<&'target mut T> for Uninit<'target, T> {
    fn from(target: &'target mut T) -> Self {
        let target: &'target mut T = target;
        let target: *mut MaybeUninit<T> = <*mut T>::cast::<MaybeUninit<T>>(target); // cast_uninit
        // SAFETY: We never write `MaybeUninit::uninit()` to `target` and never
        // expose it from a non-`unsafe` function.
        let target: &'target mut MaybeUninit<T> = unsafe { &mut *target };
        Self { target }
    }
}

impl<'target, T> From<&'target mut MaybeUninit<T>> for Uninit<'target, T> {
    fn from(target: &'target mut MaybeUninit<T>) -> Self {
        Self { target }
    }
}

impl<'target, T> Uninit<'target, T> {
    pub fn reborrow_mut(&mut self) -> Uninit<'_, T> {
        Uninit {
            target: self.target,
        }
    }

    /// # Safety
    ///
    /// The target must have been initialized, for example by a foreign
    /// function that was passed `reborrow_mut()`.
    pub unsafe fn assume_init(self) -> &'target mut T {
        unsafe { self.target.assume_init_mut() }
    }
}

impl<'target, T: Copy> Uninit<'target, T> {
    pub fn write(self, value: T) -> &'target mut T {
        self.target.write(value)
    }
}

impl<'target, T, const N: usize> From<Uninit<'target, [T; N]>>
    for super::slice::Uninit<'target, T>
{
    fn from(uninit: Uninit<'target, [T; N]>) -> Self {
        let target: *mut MaybeUninit<[T; N]> = uninit.target;
        let target: *mut [MaybeUninit<T>; N] = target.cast();
        // SAFETY: `MaybeUninit<[T; N]>` and `[MaybeUninit<T>; N]` have the
        // same size and alignment, and neither requires any of its bytes to be
        // initialized. `uninit.target` was the only reference to the array,
        // and we consumed it.
        let target: &'target mut [MaybeUninit<T>; N] = unsafe { &mut *target };
        Self::from(target.as_mut_slice())
    }
}
