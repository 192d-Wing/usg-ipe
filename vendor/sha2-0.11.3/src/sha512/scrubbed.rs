//! Fixed-frame SHA-384/512 compression leaves under the Linux zeroize profile.
//! Each leaf borrows a block and the original chaining state. It clears every
//! secret-bearing local register and scratch slot and has no synchronous unwind edge.

use crate::consts::SHA512_RK;

#[cfg(any(
    sha2_backend = "soft",
    sha2_512_backend = "soft",
    not(any(sha2_512_backend = "x86-avx2", sha2_512_backend = "aarch64-sha3"))
))]
pub(super) fn portable(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    for block in blocks {
        // SAFETY: The fixed-size arguments cover the whole state and block.
        unsafe { portable_leaf(state, block, &SHA512_RK, 0) };
    }
}

/// # Safety
/// AVX2 on x86-64 or FEAT_SHA512 on AArch64 must be usable.
#[cfg(not(any(sha2_backend = "soft", sha2_512_backend = "soft")))]
pub(super) unsafe fn hardware(state: &mut [u64; 8], blocks: &[[u8; 128]]) {
    for block in blocks {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: The caller established that AVX2 is usable.
        unsafe {
            portable_leaf(state, block, &SHA512_RK, 1)
        };
        #[cfg(target_arch = "aarch64")]
        // SAFETY: The caller established that FEAT_SHA512 is usable.
        unsafe {
            hardware_leaf(state, block, &SHA512_RK)
        };
    }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn portable_leaf(
    state: &mut [u64; 8],
    block: &[u8; 128],
    constants: &[u64; 80],
    avx2: u32,
) {
    core::arch::naked_asm!(include_str!("scrubbed/x86_64.s"));
}

#[cfg(all(
    target_arch = "aarch64",
    any(
        sha2_backend = "soft",
        sha2_512_backend = "soft",
        not(sha2_512_backend = "aarch64-sha3")
    ),
))]
#[unsafe(naked)]
unsafe extern "C" fn portable_leaf(
    state: &mut [u64; 8],
    block: &[u8; 128],
    constants: &[u64; 80],
    avx2: u32,
) {
    core::arch::naked_asm!(include_str!("scrubbed/aarch64-soft.s"));
}

#[cfg(all(
    target_arch = "aarch64",
    not(any(sha2_backend = "soft", sha2_512_backend = "soft"))
))]
#[unsafe(naked)]
unsafe extern "C" fn hardware_leaf(state: &mut [u64; 8], block: &[u8; 128], constants: &[u64; 80]) {
    core::arch::naked_asm!(include_str!("scrubbed/aarch64-sha.s"));
}
