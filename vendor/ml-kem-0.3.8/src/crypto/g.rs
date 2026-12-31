//! ML-KEM's two single-block SHA3-512 input shapes on Linux.

use crate::B32;
use keccak::{Keccak, State1600};

#[inline(never)]
pub(super) fn hash(first: &B32, tail: &[u8], a: &mut B32, b: &mut B32) {
    assert!(matches!(tail.len(), 1 | 32));
    let mut state = wipe_on_drop!(State1600::default());
    // SAFETY: The tail is either one byte or one 32-byte value. The original
    // state owner is zero-initialized, and the leaf writes only its rate lanes.
    unsafe { absorb_g_leaf(&mut state, first, tail.as_ptr(), tail.len()) };
    Keccak::new().with_f1600(|permute| permute(&mut state));
    // SAFETY: Both fixed-size destinations are borrowed exclusively and the
    // leaf reads exactly the first eight lanes from the live state owner.
    unsafe { split_g_leaf(&state, a, b) };
}

#[unsafe(naked)]
unsafe extern "C" fn absorb_g_leaf(
    state: &mut State1600,
    first: &B32,
    tail: *const u8,
    len: usize,
) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(include_str!("g-absorb-x86_64.s"));
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(include_str!("g-absorb-aarch64.s"));
}

#[unsafe(naked)]
unsafe extern "C" fn split_g_leaf(state: &State1600, a: &mut B32, b: &mut B32) {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(include_str!("g-split-x86_64.s"));
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(include_str!("g-split-aarch64.s"));
}
