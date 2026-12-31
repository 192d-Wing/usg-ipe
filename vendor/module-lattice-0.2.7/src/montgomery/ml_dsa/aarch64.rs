use super::Q;
use core::arch::asm;

// Match Lane::fqmul, with a separate shift for each signed high half.
macro_rules! multiply {
    () => {
        "mul w11, w9, w4
         smull x11, w11, w5
         smull x9, w9, w3
         asr x11, x11, #32
         asr x9, x9, #32
         sub w9, w9, w11"
    };
}

pub(super) unsafe fn butterfly<const INVERSE: bool>(
    left: *mut i32,
    right: *mut i32,
    len: usize,
    zeta: i32,
    zeta_qinv: i32,
) {
    // SAFETY: The caller covers len words in both disjoint halves.
    unsafe {
        asm!(
            "2:",
            "ldr w10, [x0]",
            "ldr w9, [x1]",
            ".if {inverse}",
            "add w11, w9, w10",
            "add w12, w11, #1024, lsl #12",
            "asr w12, w12, #23",
            "msub w11, w12, w5, w11",
            "str w11, [x0]",
            "sub w9, w9, w10",
            ".endif",
            multiply!(),
            ".if {inverse}",
            "str w9, [x1]",
            ".else",
            "sub w11, w10, w9",
            "str w11, [x1]",
            "add w10, w10, w9",
            "str w10, [x0]",
            ".endif",
            "add x0, x0, #4",
            "add x1, x1, #4",
            "subs x2, x2, #1",
            "b.ne 2b",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "cmp wzr, wzr",
            inverse = const INVERSE as u32,
            inout("x0") left => _, inout("x1") right => _, inout("x2") len => _,
            in("w3") zeta, in("w4") zeta_qinv, in("w5") Q,
            out("x9") _, out("x10") _, out("x11") _, out("x12") _,
            options(nostack),
        );
    }
}

pub(super) unsafe fn finish<const FINISH: bool, const SCALE: bool>(
    out: *mut u32,
    input: *const u32,
    scale: i32,
    scale_qinv: i32,
) {
    // SAFETY: The caller covers both rows.
    unsafe {
        asm!(
            "mov w2, #256",
            "2:",
            "ldr w9, [x1], #4",
            ".if {finish}",
            ".if {scale}",
            multiply!(),
            ".else",
            "add w11, w9, #1024, lsl #12",
            "asr w11, w11, #23",
            "msub w9, w11, w5, w9",
            ".endif",
            "and w11, w5, w9, asr #31",
            "add w9, w9, w11",
            ".endif",
            "str w9, [x0], #4",
            "subs w2, w2, #1",
            "b.ne 2b",
            "mov x9, xzr",
            "mov x11, xzr",
            "cmp wzr, wzr",
            finish = const FINISH as u32, scale = const SCALE as u32,
            inout("x0") out => _, inout("x1") input => _,
            in("w3") scale, in("w4") scale_qinv, in("w5") Q,
            out("w2") _, out("x9") _, out("x11") _,
            options(nostack),
        );
    }
}

pub(super) unsafe fn accumulate(out: *mut i32, lhs: *const u32, rhs: *const u32, qinv: i32) {
    // SAFETY: The caller covers all three rows.
    unsafe {
        asm!(
            "mov w8, #256",
            "2:",
            "ldr w9, [x1], #4",
            "ldr w10, [x2], #4",
            "smull x9, w9, w10",
            "mul w10, w9, w3",
            "smsubl x9, w10, w4, x9",
            "asr x9, x9, #32",
            "ldr w10, [x0]",
            "add w9, w9, w10",
            "str w9, [x0], #4",
            "subs w8, w8, #1",
            "b.ne 2b",
            "mov x9, xzr",
            "mov x10, xzr",
            "cmp wzr, wzr",
            inout("x0") out => _, inout("x1") lhs => _, inout("x2") rhs => _,
            in("w3") qinv, in("w4") Q,
            out("w8") _, out("x9") _, out("x10") _,
            options(nostack),
        );
    }
}
