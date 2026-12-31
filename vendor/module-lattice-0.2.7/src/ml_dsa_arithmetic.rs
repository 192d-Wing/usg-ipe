//! Borrowed ML-DSA-65/-87 arithmetic with register erasure.

use crate::{Elem, Field, Polynomial};
use array::{Array, typenum::U256};
use zeroize::Zeroizing;

const Q: u32 = 8_380_417;
const GAMMA2: u32 = (Q - 1) / 32;

#[cfg_attr(target_arch = "aarch64", path = "ml_dsa_arithmetic/aarch64.rs")]
#[cfg_attr(target_arch = "x86_64", path = "ml_dsa_arithmetic/x86_64.rs")]
mod imp;

/// Consume one FIPS 204 SampleInBall index, and apply it if it is in range.
/// Only the acceptance bit returns to the caller.
pub fn challenge_step<F: Field<Int = u32>>(
    row: &mut Array<Elem<F>, U256>,
    index: &mut [u8; 1],
    signs: &[u8; 8],
    position: u8,
    sign_bit: u8,
) -> bool {
    assert_eq!(F::Q, Q);
    assert!(sign_bit < 64);
    // SAFETY: Both row positions are bytes, and sign_bit selects one bit
    // in the eight-byte signs. The three borrows cover disjoint storage.
    unsafe {
        challenge_step_leaf(
            row.as_mut_ptr().cast(),
            index.as_mut_ptr(),
            signs.as_ptr(),
            u32::from(position),
            u32::from(sign_bit),
        )
    }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn challenge_step_leaf(
    row: *mut u32,
    index: *mut u8,
    signs: *const u8,
    position: u32,
    sign_bit: u32,
) -> bool {
    core::arch::naked_asm!(
        "movzx r9d, byte ptr [rsi]",
        "mov byte ptr [rsi], 0",
        "xor eax, eax",
        "cmp r9d, ecx",
        "ja 2f",
        "mov ecx, ecx",
        "mov r10d, [rdi + r9*4]",
        "mov [rdi + rcx*4], r10d",
        "mov r11d, r8d",
        "shr r11d, 3",
        "and r8d, 7",
        "movzx r10d, byte ptr [rdx + r11]",
        "bt r10d, r8d",
        "mov r10d, 1",
        "mov r11d, {negative}",
        "cmovc r10d, r11d",
        "mov [rdi + r9*4], r10d",
        "mov eax, 1",
        "2:",
        "xor r9d, r9d",
        "xor r10d, r10d",
        "xor r11d, r11d",
        "cmp r9d, r9d",
        "ret",
        negative = const Q - 1,
    );
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn challenge_step_leaf(
    row: *mut u32,
    index: *mut u8,
    signs: *const u8,
    position: u32,
    sign_bit: u32,
) -> bool {
    core::arch::naked_asm!(
        "ldrb w5, [x1]",
        "strb wzr, [x1]",
        "cmp w5, w3",
        "b.hi 2f",
        "ldr w6, [x0, w5, uxtw #2]",
        "str w6, [x0, w3, uxtw #2]",
        "lsr w7, w4, #3",
        "ldrb w6, [x2, w7, uxtw]",
        "and w4, w4, #7",
        "lsrv w6, w6, w4",
        "tst w6, #1",
        "mov w6, #1",
        "movz w7, #{negative_hi}, lsl #16",
        "movk w7, #{negative_lo}",
        "csel w6, w7, w6, ne",
        "str w6, [x0, w5, uxtw #2]",
        "mov w0, #1",
        "b 3f",
        "2:",
        "mov w0, wzr",
        "3:",
        "mov x5, xzr",
        "mov x6, xzr",
        "mov x7, xzr",
        "cmp wzr, wzr",
        "ret",
        negative_hi = const (Q - 1) >> 16,
        negative_lo = const (Q - 1) & 0xffff,
    );
}

/// Compute the canonical sum or difference directly in the original response row.
pub fn response<F: Field<Int = u32>, const ADD: bool>(
    out: &mut Array<Elem<F>, U256>,
    rhs: &Array<Elem<F>, U256>,
) {
    assert_eq!(F::Q, Q);
    // SAFETY: These distinct borrows cover 256 aligned words each.
    unsafe { imp::row::<false, ADD>(out.as_mut_ptr().cast(), rhs.as_ptr().cast()) };
}

/// Write HighBits of the commitment to the initialized output row.
pub fn high_bits<F: Field<Int = u32>>(
    out: &mut Array<Elem<F>, U256>,
    input: &Array<Elem<F>, U256>,
) {
    assert_eq!(F::Q, Q);
    // SAFETY: These distinct borrows cover 256 aligned words each.
    unsafe { imp::row::<true, false>(out.as_mut_ptr().cast(), input.as_ptr().cast()) };
}

/// Check both response bounds and return only their joint decision.
pub fn response_within_bounds<F: Field<Int = u32>>(
    z: &[Polynomial<F>],
    z_bound: u32,
    r: &[Polynomial<F>],
    r_bound: u32,
) -> bool {
    assert_eq!(F::Q, Q);
    let mut rejected = Zeroizing::new(0u8);
    if !z.is_empty() {
        // SAFETY: Polynomial and Elem are transparent. The nonempty slice
        // covers the specified words, and the flag is separately owned.
        unsafe {
            imp::record_bound::<false>(z.as_ptr().cast(), z.len() * 256, z_bound, &mut *rejected);
        }
    }
    if !r.is_empty() {
        // SAFETY: Identical bounds and ownership to the centered norm above.
        unsafe {
            imp::record_bound::<true>(r.as_ptr().cast(), r.len() * 256, r_bound, &mut *rejected);
        }
    }
    *rejected == 0
}

/// Unpack the 20-bit ExpandMask representation used by ML-DSA-65 and -87.
pub fn unpack_mask<F: Field<Int = u32>>(packed: &[u8; 640], out: &mut Array<Elem<F>, U256>) {
    assert_eq!(F::Q, Q);
    // SAFETY: The input has exactly five bytes per output pair.
    unsafe { imp::unpack_mask(packed.as_ptr(), out.as_mut_ptr().cast()) };
}

/// Pack pairs of four-bit HighBits coefficients for the commitment hash.
pub fn pack_high<F: Field<Int = u32>>(row: &Array<Elem<F>, U256>, out: &mut [u8; 128]) {
    assert_eq!(F::Q, Q);
    // SAFETY: The input is 256 words and the output is 128 bytes.
    unsafe { imp::pack_high(row.as_ptr().cast(), out.as_mut_ptr()) };
}
