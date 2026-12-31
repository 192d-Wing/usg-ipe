//! Fixed-frame SHA-224/256 compression leaves for zeroizing Linux builds.
//!
//! The leaves implement FIPS 180-4 section 6.2.2. They borrow the original
//! state and block and have no calls or synchronous unwind edges. Each leaf
//! clears every local stack slot and register it used for secret data.

use crate::consts::SHA256_RK;

#[cfg(any(
    sha2_backend = "soft",
    sha2_256_backend = "soft",
    not(any(sha2_256_backend = "x86-sha", sha2_256_backend = "aarch64-sha2"))
))]
pub(super) fn portable(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    for block in blocks {
        // SAFETY: The fixed-size borrows cover the state and entire block.
        unsafe { portable_leaf(state, block, &SHA256_RK) };
    }
}

/// # Safety
/// The caller must establish SHA and SSE4.1 on x86-64 or FEAT_SHA256 on AArch64.
#[cfg(not(any(sha2_backend = "soft", sha2_256_backend = "soft")))]
pub(super) unsafe fn hardware(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    #[cfg(target_arch = "x86_64")]
    let clear_upper = u32::from(avx_cleanup::get());
    #[cfg(target_arch = "aarch64")]
    let clear_upper = 0;
    for block in blocks {
        // SAFETY: The backend check supplies the instruction-set requirements
        // and clear_upper is set only when the CPU and OS support AVX.
        unsafe { hardware_leaf(state, block, &SHA256_RK, clear_upper) };
    }
}

#[cfg(all(
    target_arch = "x86_64",
    not(any(sha2_backend = "soft", sha2_256_backend = "soft"))
))]
cpufeatures::new!(avx_cleanup, "avx");

#[cfg(any(
    sha2_backend = "soft",
    sha2_256_backend = "soft",
    not(any(sha2_256_backend = "x86-sha", sha2_256_backend = "aarch64-sha2"))
))]
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn portable_leaf(state: &mut [u32; 8], block: &[u8; 64], constants: &[u32; 64]) {
    core::arch::naked_asm!(include_str!("scrubbed/x86_64-soft.s"));
}

#[cfg(any(
    sha2_backend = "soft",
    sha2_256_backend = "soft",
    not(any(sha2_256_backend = "x86-sha", sha2_256_backend = "aarch64-sha2"))
))]
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn portable_leaf(state: &mut [u32; 8], block: &[u8; 64], constants: &[u32; 64]) {
    core::arch::naked_asm!(include_str!("scrubbed/aarch64-soft.s"));
}

#[cfg(all(
    target_arch = "x86_64",
    not(any(sha2_backend = "soft", sha2_256_backend = "soft"))
))]
#[unsafe(naked)]
unsafe extern "C" fn hardware_leaf(
    state: &mut [u32; 8],
    block: &[u8; 64],
    constants: &[u32; 64],
    clear_upper: u32,
) {
    core::arch::naked_asm!(include_str!("scrubbed/x86_64-sha.s"));
}

#[cfg(all(
    target_arch = "aarch64",
    not(any(sha2_backend = "soft", sha2_256_backend = "soft"))
))]
#[unsafe(naked)]
unsafe extern "C" fn hardware_leaf(
    state: &mut [u32; 8],
    block: &[u8; 64],
    constants: &[u32; 64],
    clear_upper: u32,
) {
    core::arch::naked_asm!(include_str!("scrubbed/aarch64-sha.s"));
}
