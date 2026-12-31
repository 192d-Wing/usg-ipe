//! Fixed-frame Keccak-p[1600] leaf code for the Linux provider.
//!
//! FIPS 202 §3.2 defines the five steps in each round. The leaf mutates the
//! borrowed state in place, using one five-lane scratch row for theta and chi.
//! It has no calls, panic edges, red-zone spills or callee-saved state copies.
//! Every slot and register written with an intermediate is cleared before
//! return. Rust can unwind before or after the leaf, never from inside it.

use crate::consts::{PI, RC, RHO};
use crate::types::State1600;

// The byte offset of the destination lane and the left rotation, packed in
// little-endian order so each architecture can load one public table entry.
const CYCLE: [u16; 24] = {
    let mut cycle = [0; 24];
    let mut i = 0;
    while i < cycle.len() {
        cycle[i] = (PI[i] * 8) as u16 | ((RHO[i] as u16) << 8);
        i += 1;
    }
    cycle
};

pub(crate) fn portable<const ROUNDS: usize>(state: &mut State1600) {
    // SAFETY: mode zero uses only the architecture baseline.
    unsafe { permute::<ROUNDS>(state, 0) };
}

/// Run the leaf using the requested instruction set.
/// Mode 1 uses BMI1 (x86-64) or SHA3 (AArch64). Mode 2 uses AVX-512VL (x86-64).
///
/// # Safety
/// The caller must have checked the CPU and OS support for the selected mode.
pub(super) unsafe fn permute<const ROUNDS: usize>(state: &mut State1600, mode: u32) {
    const { assert!(ROUNDS <= RC.len()) };
    let constants = &RC[RC.len() - ROUNDS..];
    // SAFETY: the state and table lengths match the leaf's layout. All loop
    // bounds, addresses, and dispatch decisions depend solely on public inputs.
    unsafe { keccak_p1600_leaf(state, constants.as_ptr(), ROUNDS, CYCLE.as_ptr(), mode) };
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn keccak_p1600_leaf(
    state: &mut State1600,
    constants: *const u64,
    rounds: usize,
    cycle: *const u16,
    mode: u32,
) {
    core::arch::naked_asm!(include_str!("scrubbed/x86_64.s"));
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn keccak_p1600_leaf(
    state: &mut State1600,
    constants: *const u64,
    rounds: usize,
    cycle: *const u16,
    mode: u32,
) {
    core::arch::naked_asm!(include_str!("scrubbed/aarch64.s"));
}

#[cfg(target_arch = "aarch64")]
pub(crate) mod arm {
    use crate::{Backend as KeccakBackend, Fn1600};
    #[cfg(feature = "parallel")]
    use hybrid_array::typenum::U2;

    pub(crate) struct Backend;

    impl KeccakBackend for Backend {
        #[cfg(feature = "parallel")]
        type ParSize1600 = U2;

        #[inline]
        fn get_p1600<const ROUNDS: usize>() -> Fn1600 {
            // SAFETY: Keccak dispatch only selects this backend with FEAT_SHA3.
            |state| unsafe { super::permute::<ROUNDS>(state, 1) }
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(keccak_backend = "soft")))]
pub(crate) mod x86 {
    use crate::{Backend, Fn1600};
    #[cfg(feature = "parallel")]
    use hybrid_array::typenum::U4;

    pub(crate) struct Avx2Backend;
    pub(crate) struct Avx512Backend;

    impl Backend for Avx2Backend {
        #[cfg(feature = "parallel")]
        type ParSize1600 = U4;

        #[inline]
        fn get_p1600<const ROUNDS: usize>() -> Fn1600 {
            // SAFETY: Keccak dispatch only selects this backend with BMI1.
            |state| unsafe { super::permute::<ROUNDS>(state, 1) }
        }
    }

    impl Backend for Avx512Backend {
        #[cfg(feature = "parallel")]
        type ParSize1600 = U4;

        #[inline]
        fn get_p1600<const ROUNDS: usize>() -> Fn1600 {
            // SAFETY: Keccak dispatch only selects this backend with AVX-512VL.
            |state| unsafe { super::permute::<ROUNDS>(state, 2) }
        }
    }
}
