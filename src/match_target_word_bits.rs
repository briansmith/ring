/// Like `cfg_if!` but based on the size of `bb::Word`, which isn't always the
/// size of a pointer. In Rust code, this is the only place that decides what
/// that size is.
//
// Keep this in sync with include/ring-core/target.h.
macro_rules! match_target_word_bits {
    {
        64 => { $( $if_64:tt )* },
        32 => { $( $if_32:tt )* },
        $( _ => { $( $otherwise:tt )* } )?
    } => {
        cfg_if::cfg_if! {
            // TODO: Some of these targets, such as bpf and sparc64, have 64-bit
            // arithmetic but no instruction for the high half of a 64x64->128
            // multiplication.
            //
            // TODO: For wasm64, this assumes that the host is 64-bit. Revisit
            // what to do for hosts that aren't.
            if #[cfg(any(
                target_arch = "aarch64",
                target_arch = "x86_64",
                all(
                    target_pointer_width = "64",
                    // 64-bit pointers, 32-bit arithmetic that emulates 64-bit.
                    // TODO: Revisit for upcoming generations?
                    not(any(target_arch = "amdgpu", target_arch = "nvptx64"))
                )
            ))] {
                $( $if_64 )*
            } else if #[cfg(any(target_pointer_width = "32", target_pointer_width = "64"))] {
                $( $if_32 )*
            } else {
                $( $( $otherwise )* )?
            }
        }
    };

    {
        64 | 32 => { $( $if_64_or_32:item )* },
        $( _ => { $( $otherwise:tt )* } )?
    } => {
        cfg_if::cfg_if! {
            if #[cfg(any(target_pointer_width = "32", target_pointer_width = "64"))] {
                $( $if_64_or_32 )*
            } else {
                $( $( $otherwise )* )?
            }
        }
    };
}
