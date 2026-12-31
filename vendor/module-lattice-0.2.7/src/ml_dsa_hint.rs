//! FIPS 204 MakeHint and ct0 norm update for the ML-DSA-65/-87 profile.
//!
//! The assembly leaf keeps all intermediate values in volatile integer
//! registers, writes the original owners, and clears those registers and the
//! condition flags before returning. There are no calls or synchronous
//! unwind edges in the leaf.

const Q: u32 = 8_380_417;
const GAMMA2: u32 = (Q - 1) / 32;

/// Whether the coefficient modulus and rounding widths match this leaf.
pub const fn supports(modulus: u32, gamma2: u32, two_gamma2: u32) -> bool {
    modulus == Q && gamma2 == GAMMA2 && two_gamma2 == 2 * GAMMA2
}

/// Write one hint and update its count and the ct0 norm bound.
///
/// The coefficients must be canonical ML-DSA field values using the
/// ML-DSA-65/-87 rounding widths. This function is memory safe for all inputs.
pub fn write_hint(r: &u32, ct0: &u32, out: &mut bool, weight: &mut usize, within_bound: &mut bool) {
    // SAFETY: Rust provides exclusive output references and aligned input
    // references to words. The leaf writes one canonical boolean to each
    // flag and a machine word to the weight. Inputs are canonical field
    // coefficients and the caller selects the matching public parameters.
    unsafe { write_hint_leaf(r, ct0, out, weight, within_bound) }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn write_hint_leaf(
    r: &u32,
    ct0: &u32,
    out: &mut bool,
    weight: &mut usize,
    within_bound: &mut bool,
) {
    core::arch::naked_asm!(
        include_str!("ml_dsa_hint/x86_64.s"),
        modulus = const Q,
        gamma2 = const GAMMA2,
        bias = const GAMMA2 - 1,
    );
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn write_hint_leaf(
    r: &u32,
    ct0: &u32,
    out: &mut bool,
    weight: &mut usize,
    within_bound: &mut bool,
) {
    core::arch::naked_asm!(
        include_str!("ml_dsa_hint/aarch64.s"),
        modulus_lo = const (Q & 0xffff),
        modulus_hi = const (Q >> 16),
        gamma2_lo = const (GAMMA2 & 0xffff),
        gamma2_hi = const (GAMMA2 >> 16),
    );
}

/// Check the accumulated norm and weight, erase both, and return the decision.
pub fn finish_hint(weight: &mut usize, within_bound: &mut bool, omega: usize) -> bool {
    // SAFETY: Both owners are valid, aligned and uniquely borrowed. The leaf
    // clears them and returns a canonical boolean containing only the final
    // accept/reject result. Their Rust guards also cover earlier unwinds.
    unsafe { finish_hint_leaf(weight, within_bound, omega) }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn finish_hint_leaf(
    weight: &mut usize,
    within_bound: &mut bool,
    omega: usize,
) -> bool {
    core::arch::naked_asm!(
        "cmp qword ptr [rdi], rdx",
        "setbe al",
        "and al, byte ptr [rsi]",
        "movzx eax, al",
        "mov qword ptr [rdi], 0",
        "mov byte ptr [rsi], 0",
        "cmp edx, edx",
        "ret",
    );
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn finish_hint_leaf(
    weight: &mut usize,
    within_bound: &mut bool,
    omega: usize,
) -> bool {
    core::arch::naked_asm!(
        "ldr x3, [x0]",
        "cmp x3, x2",
        "cset w4, ls",
        "ldrb w3, [x1]",
        "and w4, w4, w3",
        "str xzr, [x0]",
        "strb wzr, [x1]",
        "mov x0, x4",
        "mov x3, xzr",
        "mov x4, xzr",
        "cmp wzr, wzr",
        "ret",
    );
}
