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
    cpu,
    limb::{LIMB_BITS, Limb},
    polyfill::uninit::Uninit,
};
use cfg_if::cfg_if;
use core::num::NonZero;

pub const NUM_LIMBS: usize = 256 / LIMB_BITS;
const _: () = assert!(NUM_LIMBS * LIMB_BITS == 256);

pub type Limbs = [Limb; NUM_LIMBS];

#[derive(Clone, Copy)]
pub struct Cpu {
    // The `flags` argument of the C functions that choose between
    // implementations. Keep the bits in sync with `P256_FLAG_*` in
    // p256-nistz.h.
    #[cfg(target_arch = "x86_64")]
    flags: u32,
}

impl From<cpu::Features> for Cpu {
    #[inline(always)]
    fn from(cpu: cpu::Features) -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            use cpu::{
                GetFeature as _,
                intel::{Adx, Avx2, Bmi2},
            };
            const ADX_BMI2: u32 = 1 << 0;
            const AVX2: u32 = 1 << 1;
            let values = cpu.values();
            let adx_bmi2: Option<(Adx, Bmi2)> = values.get_feature();
            let avx2: Option<Avx2> = values.get_feature();
            Self {
                flags: (if adx_bmi2.is_some() { ADX_BMI2 } else { 0 })
                    | (if avx2.is_some() { AVX2 } else { 0 }),
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = cpu;
            Self {}
        }
    }
}

impl Cpu {
    // The C functions that take `flags` on every target ignore it except on
    // x86_64.
    fn flags(self) -> u32 {
        #[cfg(target_arch = "x86_64")]
        {
            self.flags
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            0
        }
    }
}

// Calls `$name` with `$args`, plus the flags from `$cpu` on x86_64. The caller
// must write `unsafe { ... }` around the call since the macro calls the
// C function in an `unsafe` block.
macro_rules! call_ffi {
    ( $cpu:expr, unsafe { $name:ident ( $( $arg:expr ),* $(,)? ) } ) => {{
        let cpu: Cpu = $cpu;
        #[cfg(target_arch = "x86_64")]
        {
            unsafe { $name($( $arg, )* cpu.flags) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = cpu;
            unsafe { $name($( $arg ),*) }
        }
    }};
}

pub fn point_mul_base<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    g_scalar: &Limbs,
    cpu: Cpu,
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_mul_base(
            r: *mut [Limbs; 3],
            g_scalar: *const Limbs,
            flags: u32,
        );
    }
    unsafe {
        p256_point_mul_base(r.as_mut_ptr(), g_scalar, cpu.flags());
        r.assume_init()
    }
}

pub fn point_mul<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    p_scalar: &Limbs,
    [p_x, p_y]: [&Limbs; 2],
    cpu: Cpu,
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_mul(
            r: *mut [Limbs; 3],
            p_scalar: *const Limbs,
            p_x: *const Limbs,
            p_y: *const Limbs,
            flags: u32,
        );
    }
    unsafe {
        p256_point_mul(r.as_mut_ptr(), p_scalar, p_x, p_y, cpu.flags());
        r.assume_init()
    }
}

pub fn point_mul_base_vartime<'r>(
    r: Uninit<'r, [Limbs; 3]>,
    g_scalar: &Limbs,
    cpu: Cpu,
) -> &'r mut [Limbs; 3] {
    cfg_if! {
        if #[cfg(any(all(target_arch = "aarch64", target_endian = "little"),
                     target_arch = "x86_64"))] {
            prefixed_extern! {
                unsafe fn p256_point_mul_base_vartime(
                    r: *mut [Limbs; 3],
                    g_scalar: *const Limbs,
                    flags: u32,
                );
            }
            let mut r = r;
            unsafe {
                p256_point_mul_base_vartime(r.as_mut_ptr(), g_scalar, cpu.flags());
                r.assume_init()
            }
        } else {
            point_mul_base(r, g_scalar, cpu)
        }
    }
}

pub fn point_add<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    b: &[Limbs; 3],
    cpu: Cpu,
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_add(
            r: *mut [Limbs; 3],
            a: *const [Limbs; 3],
            b: *const [Limbs; 3],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }
    call_ffi!(cpu, unsafe { p256_point_add(r.as_mut_ptr(), a, b) });
    unsafe { r.assume_init() }
}

#[cfg(test)]
pub fn point_add_affine<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    b: &[Limbs; 2],
    cpu: Cpu,
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_add_affine(
            r: *mut [Limbs; 3],
            a: *const [Limbs; 3],
            b: *const [Limbs; 2],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }
    call_ffi!(cpu, unsafe { p256_point_add_affine(r.as_mut_ptr(), a, b) });
    unsafe { r.assume_init() }
}

#[cfg(test)]
pub fn point_double<'r>(
    mut r: Uninit<'r, [Limbs; 3]>,
    a: &[Limbs; 3],
    cpu: Cpu,
) -> &'r mut [Limbs; 3] {
    prefixed_extern! {
        unsafe fn p256_point_double(
            r: *mut [Limbs; 3],
            a: *const [Limbs; 3],
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }
    call_ffi!(cpu, unsafe { p256_point_double(r.as_mut_ptr(), a) });
    unsafe { r.assume_init() }
}

pub fn scalar_mul_mont<'r>(
    mut r: Uninit<'r, Limbs>,
    a: &Limbs,
    b: &Limbs,
    cpu: Cpu,
) -> &'r mut Limbs {
    prefixed_extern! {
        // `r` may alias `a` and/or `b`.
        unsafe fn p256_scalar_mul_mont(
            r: *mut Limbs,
            a: *const Limbs,
            b: *const Limbs,
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }
    call_ffi!(cpu, unsafe { p256_scalar_mul_mont(r.as_mut_ptr(), a, b) });
    unsafe { r.assume_init() }
}

/// Writes `a` squared `rep` times.
pub fn scalar_sqr_rep_mont<'r>(
    mut r: Uninit<'r, Limbs>,
    a: &Limbs,
    rep: NonZero<LeakyWord>,
    cpu: Cpu,
) -> &'r mut Limbs {
    const _: () = assert!(size_of::<LeakyWord>() == size_of::<Limb>());
    prefixed_extern! {
        unsafe fn p256_scalar_sqr_rep_mont(
            r: *mut Limbs,
            a: *const Limbs,
            rep: NonZero<LeakyWord>,
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }
    call_ffi!(cpu, unsafe {
        p256_scalar_sqr_rep_mont(r.as_mut_ptr(), a, rep)
    });
    unsafe { r.assume_init() }
}

pub fn elem_mul_mont<'r>(
    mut r: Uninit<'r, Limbs>,
    a: &Limbs,
    b: &Limbs,
    cpu: Cpu,
) -> &'r mut Limbs {
    prefixed_extern! {
        // `r` may alias `a` and/or `b`.
        unsafe fn p256_mul_mont(
            r: *mut Limbs,
            a: *const Limbs,
            b: *const Limbs,
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }
    call_ffi!(cpu, unsafe { p256_mul_mont(r.as_mut_ptr(), a, b) });
    unsafe { r.assume_init() }
}

pub fn elem_sqr_mont<'r>(mut r: Uninit<'r, Limbs>, a: &Limbs, cpu: Cpu) -> &'r mut Limbs {
    prefixed_extern! {
        // `r` may alias `a`.
        unsafe fn p256_sqr_mont(
            r: *mut Limbs,
            a: *const Limbs,
            #[cfg(target_arch = "x86_64")]
            flags: u32,
        );
    }
    call_ffi!(cpu, unsafe { p256_sqr_mont(r.as_mut_ptr(), a) });
    unsafe { r.assume_init() }
}
