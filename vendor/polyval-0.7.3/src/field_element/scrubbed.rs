//! Linux LP64 POLYVAL block multiplication without secret stack slots.
//!
//! RFC 8452 section 3 defines dot(a, h) as a * h * x^-128.
//! Scan a from least to most significant bit. Each iteration conditionally
//! XORs h into the result and divides by x. Division shifts right and, for
//! an odd low bit, XORs the modulus with its constant term removed and
//! divided by x (0xe1 in the top byte). Masks implement both selections.

use super::FieldElement;
use crate::Block;

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("scrubbed_x86_64.S"));

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(include_str!("scrubbed_aarch64.S"));

unsafe extern "C" {
    fn polyval_portable_block(acc: *mut u8, block: *const u8, key: *const u8);
}

pub(crate) fn update(acc: &mut FieldElement, block: &Block, key: &FieldElement) {
    // SAFETY: all three buffers contain 16 initialized bytes. The mutable
    // accumulator borrow excludes aliases and both inputs remain read-only.
    unsafe { polyval_portable_block(acc.0.as_mut_ptr(), block.as_ptr(), key.0.as_ptr()) }
}
