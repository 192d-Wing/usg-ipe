//! FIPS 203 Algorithms 9 and 10 for secret polynomials on Linux.
//!
//! The output owner is the working polynomial. The leaf has no calls and
//! uses fixed public bounds and twiddle addresses. Its only secret working
//! registers are explicitly cleared before returning.

use super::{Elem, ZETA_POW_BITREV};
use array::{Array, typenum::U256};

pub(super) fn transform(input: &Array<Elem, U256>, output: &mut Array<Elem, U256>, inverse: bool) {
    // SAFETY: These fixed-size borrows cover all coefficients and twiddles.
    unsafe { ntt_leaf(input, output, &ZETA_POW_BITREV, u32::from(inverse)) };
}

#[unsafe(naked)]
unsafe extern "C" fn ntt_leaf(
    input: &Array<Elem, U256>,
    output: &mut Array<Elem, U256>,
    twiddles: &[Elem; 128],
    inverse: u32,
) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(include_str!("scrubbed/x86_64.s"));
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(include_str!("scrubbed/aarch64.s"));
}

pub(super) fn base_accumulate(
    a: &Array<Elem, U256>,
    b: &Array<Elem, U256>,
    output: &mut Array<Elem, U256>,
) {
    // SAFETY: Fixed borrows cover both inputs, the original output, and twiddles.
    unsafe { base_accumulate_leaf(a, b, output, &super::GAMMA) };
}

pub(super) fn field_add(output: &mut Array<Elem, U256>, b: &Array<Elem, U256>, subtract: bool) {
    // SAFETY: The original output is also the first input, read before each write.
    unsafe { field_add_leaf(output, b, u32::from(subtract)) };
}

#[unsafe(naked)]
unsafe extern "C" fn base_accumulate_leaf(
    a: &Array<Elem, U256>,
    b: &Array<Elem, U256>,
    output: &mut Array<Elem, U256>,
    gamma: &[Elem; 128],
) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(include_str!("scrubbed/base-x86_64.s"));
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(include_str!("scrubbed/base-aarch64.s"));
}

#[unsafe(naked)]
unsafe extern "C" fn field_add_leaf(
    output: &mut Array<Elem, U256>,
    b: &Array<Elem, U256>,
    subtract: u32,
) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(include_str!("scrubbed/add-x86_64.s"));
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(include_str!("scrubbed/add-aarch64.s"));
}

pub(super) fn add_message(output: &mut Array<Elem, U256>, message: &crate::B32) {
    // SAFETY: These fixed borrows cover 256 coefficients and 256 message bits.
    unsafe { add_message_leaf(output, message) };
}

#[unsafe(naked)]
unsafe extern "C" fn add_message_leaf(output: &mut Array<Elem, U256>, message: &crate::B32) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(include_str!("scrubbed/message-x86_64.s"));
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(include_str!("scrubbed/message-aarch64.s"));
}

pub(crate) fn compress(input: &Array<Elem, U256>, output: &mut [u8], width: usize) {
    assert!((1..=15).contains(&width));
    assert_eq!(output.len(), 32 * width);
    // SAFETY: The leaf reads exactly 256 coefficients and emits 32 * width bytes.
    unsafe { compress_leaf(input, output.as_mut_ptr(), width) };
}

#[unsafe(naked)]
unsafe extern "C" fn compress_leaf(input: &Array<Elem, U256>, output: *mut u8, width: usize) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(include_str!("scrubbed/compress-x86_64.s"));
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(include_str!("scrubbed/compress-aarch64.s"));
}

pub(crate) fn select_shared(
    rejection: &mut crate::B32,
    accepted: &crate::B32,
    candidate: &[u8],
    received: &[u8],
) {
    assert_eq!(candidate.len(), received.len());
    // SAFETY: Both ciphertext borrows have the declared public length; the
    // supplied key borrows are exactly 32 bytes and do not overlap.
    unsafe {
        select_shared_leaf(
            rejection,
            accepted,
            candidate.as_ptr(),
            received.as_ptr(),
            candidate.len(),
        )
    };
}

#[unsafe(naked)]
unsafe extern "C" fn select_shared_leaf(
    rejection: &mut crate::B32,
    accepted: &crate::B32,
    candidate: *const u8,
    received: *const u8,
    len: usize,
) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(include_str!("scrubbed/rejection-x86_64.s"));
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(include_str!("scrubbed/rejection-aarch64.s"));
}
