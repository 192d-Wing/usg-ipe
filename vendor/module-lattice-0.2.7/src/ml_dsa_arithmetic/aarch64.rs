use super::{GAMMA2, Q};
use core::arch::asm;

pub(super) unsafe fn row<const HIGH: bool, const ADD: bool>(out: *mut u32, rhs: *const u32) {
    // SAFETY: The caller covers both 256-word rows.
    unsafe {
        asm!(
            "mov w9, #256",
            "2:",
            "ldr w10, [x1], #4",
            ".if {high}",
            "add w10, w10, w3",
            "lsr w10, w10, #9",
            "add w10, w10, w10, lsr #10",
            "add w10, w10, #1",
            "ubfx w10, w10, #10, #4",
            ".else",
            "ldr w11, [x0]",
            ".if {add}",
            "add w10, w10, w11",
            "sub w10, w10, w2",
            ".else",
            "sub w10, w11, w10",
            ".endif",
            "and w11, w2, w10, asr #31",
            "add w10, w10, w11",
            ".endif",
            "str w10, [x0], #4",
            "subs w9, w9, #1",
            "b.ne 2b",
            "mov w10, wzr",
            "mov w11, wzr",
            "cmp wzr, wzr",
            high = const HIGH as u32, add = const ADD as u32,
            inout("x0") out => _, inout("x1") rhs => _, in("w2") Q, in("w3") (GAMMA2 - 1),
            out("w9") _, out("w10") _, out("w11") _,
            options(nostack),
        );
    }
}

pub(super) unsafe fn record_bound<const LOW: bool>(
    row: *const u32,
    len: usize,
    bound: u32,
    rejected: *mut u8,
) {
    // SAFETY: The caller covers the specified nonempty coefficient range. The scratch flag is owned by the caller.
    unsafe {
        asm!(
            "mov w8, wzr",
            "2:",
            "ldr w10, [x0], #4",
            ".if {low}",
            "add w11, w10, w3",
            "lsr w11, w11, #9",
            "add w11, w11, w11, lsr #10",
            "add w11, w11, #1",
            "lsr w11, w11, #10",
            "mul w11, w11, w4",
            "cmp w11, w5",
            "cset w12, eq",
            "sub w10, w10, w11",
            "sub w10, w10, w12",
            "cmp w10, #0",
            "cneg w10, w10, lt",
            ".else",
            "sub w11, w2, w10",
            "cmp w10, w11",
            "csel w10, w10, w11, lo",
            ".endif",
            "cmp w10, w1",
            "cset w12, hs",
            "orr w8, w8, w12",
            "subs x9, x9, #1",
            "b.ne 2b",
            "ldrb w13, [x6]",
            "orr w13, w13, w8",
            "strb w13, [x6]",
            "mov w8, wzr",
            "mov w13, wzr",
            "mov w10, wzr",
            "mov w11, wzr",
            "mov w12, wzr",
            "cmp wzr, wzr",
            low = const LOW as u32,
            inout("x0") row => _, in("w1") bound, in("w2") Q,
            in("w3") (GAMMA2 - 1), in("w4") (2 * GAMMA2), in("w5") (Q - 1),
            in("x6") rejected, out("w8") _, out("w13") _, inout("x9") len => _, out("w10") _, out("w11") _, out("w12") _,
            options(nostack),
        );
    }
}

pub(super) unsafe fn unpack_mask(input: *const u8, out: *mut u32) {
    // SAFETY: Each iteration consumes five bytes and writes two words.
    unsafe {
        asm!(
            "mov w8, #128",
            "mov w13, #524288",
            "2:",
            "ldrb w9, [x0]",
            "ldrb w10, [x0, #1]",
            "orr w9, w9, w10, lsl #8",
            "ldrb w10, [x0, #2]",
            "orr w9, w9, w10, lsl #16",
            "and w9, w9, #0xfffff",
            "lsr w10, w10, #4",
            "ldrb w11, [x0, #3]",
            "orr w10, w10, w11, lsl #4",
            "ldrb w11, [x0, #4]",
            "orr w10, w10, w11, lsl #12",
            "sub w9, w13, w9",
            "sub w10, w13, w10",
            "and w11, w2, w9, asr #31",
            "and w12, w2, w10, asr #31",
            "add w9, w9, w11",
            "add w10, w10, w12",
            "stp w9, w10, [x1], #8",
            "add x0, x0, #5",
            "subs w8, w8, #1",
            "b.ne 2b",
            "mov w9, wzr",
            "mov w10, wzr",
            "mov w11, wzr",
            "mov w12, wzr",
            "cmp wzr, wzr",
            inout("x0") input => _, inout("x1") out => _, in("w2") Q,
            out("w8") _, out("w9") _, out("w10") _, out("w11") _, out("w12") _, out("w13") _,
            options(nostack),
        );
    }
}

pub(super) unsafe fn pack_high(input: *const u32, out: *mut u8) {
    // SAFETY: Each iteration reads two words and writes one byte.
    unsafe {
        asm!(
            "mov w8, #128",
            "2:",
            "ldp w9, w10, [x0], #8",
            "orr w9, w9, w10, lsl #4",
            "strb w9, [x1], #1",
            "subs w8, w8, #1",
            "b.ne 2b",
            "mov w9, wzr",
            "mov w10, wzr",
            "cmp wzr, wzr",
            inout("x0") input => _, inout("x1") out => _,
            out("w8") _, out("w9") _, out("w10") _,
            options(nostack),
        );
    }
}
