use super::{GAMMA2, Q};
use core::arch::asm;

pub(super) unsafe fn row<const HIGH: bool, const ADD: bool>(out: *mut u32, rhs: *const u32) {
    // SAFETY: The caller covers both 256-word rows.
    unsafe {
        asm!(
            "mov ecx, 256",
            "2:",
            "mov eax, [rsi]",
            ".if {high}",
            "add eax, {bias}",
            "shr eax, 9",
            "mov edx, eax",
            "shr edx, 10",
            "lea eax, [rax + rdx + 1]",
            "shr eax, 10",
            "and eax, 15",
            ".else",
            "mov edx, [rdi]",
            ".if {add}",
            "add edx, eax",
            "sub edx, {q}",
            ".else",
            "sub edx, eax",
            ".endif",
            "mov eax, edx",
            "sar edx, 31",
            "and edx, {q}",
            "add eax, edx",
            ".endif",
            "mov [rdi], eax",
            "add rdi, 4",
            "add rsi, 4",
            "dec ecx",
            "jnz 2b",
            "xor eax, eax",
            "xor edx, edx",
            "cmp eax, eax",
            high = const HIGH as u32, add = const ADD as u32,
            q = const Q, bias = const GAMMA2 - 1,
            inout("rdi") out => _, inout("rsi") rhs => _,
            out("eax") _, out("ecx") _, out("edx") _,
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
            "xor r8d, r8d",
            "2:",
            "mov eax, [rdi]",
            ".if {low}",
            "lea edx, [rax + {bias}]",
            "shr edx, 9",
            "mov r9d, edx",
            "shr r9d, 10",
            "lea edx, [rdx + r9 + 1]",
            "shr edx, 10",
            "imul edx, edx, {modulus}",
            "xor r9d, r9d",
            "cmp edx, {q_minus_1}",
            "sete r9b",
            "sub eax, edx",
            "sub eax, r9d",
            "mov edx, eax",
            "neg edx",
            "test eax, eax",
            "cmovs eax, edx",
            ".else",
            "mov edx, {q}",
            "sub edx, eax",
            "cmp eax, edx",
            "cmova eax, edx",
            ".endif",
            "cmp eax, esi",
            "setae r9b",
            "or r8b, r9b",
            "add rdi, 4",
            "dec rcx",
            "jnz 2b",
            "or [r10], r8b",
            "xor eax, eax",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor edx, edx",
            "cmp edx, edx",
            low = const LOW as u32,
            bias = const GAMMA2 - 1, modulus = const 2 * GAMMA2,
            q_minus_1 = const Q - 1, q = const Q,
            inout("rdi") row => _, in("esi") bound,
            in("r10") rejected, out("eax") _, out("edx") _, inout("rcx") len => _, out("r8") _, out("r9") _,
            options(nostack),
        );
    }
}

pub(super) unsafe fn unpack_mask(input: *const u8, out: *mut u32) {
    // SAFETY: Each iteration consumes five bytes and writes two words.
    unsafe {
        asm!(
            "mov ecx, 128",
            "2:",
            "mov eax, [rdi]",
            "movzx edx, byte ptr [rdi + 4]",
            "shl rdx, 32",
            "or rax, rdx",
            "mov edx, eax",
            "and edx, 0xfffff",
            "shr rax, 20",
            "mov r8d, 524288",
            "mov r9d, r8d",
            "sub r8d, edx",
            "sub r9d, eax",
            "mov eax, r8d",
            "mov edx, r9d",
            "sar eax, 31",
            "sar edx, 31",
            "and eax, {q}",
            "and edx, {q}",
            "add eax, r8d",
            "add edx, r9d",
            "mov [rsi], eax",
            "mov [rsi + 4], edx",
            "add rdi, 5",
            "add rsi, 8",
            "dec ecx",
            "jnz 2b",
            "xor eax, eax",
            "xor edx, edx",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "cmp eax, eax",
            q = const Q,
            inout("rdi") input => _, inout("rsi") out => _,
            out("rax") _, out("rcx") _, out("rdx") _, out("r8") _, out("r9") _,
            options(nostack),
        );
    }
}

pub(super) unsafe fn pack_high(input: *const u32, out: *mut u8) {
    // SAFETY: Each iteration reads two words and writes one byte.
    unsafe {
        asm!(
            "mov ecx, 128",
            "2:",
            "mov eax, [rdi + 4]",
            "shl eax, 4",
            "or eax, [rdi]",
            "mov [rsi], al",
            "add rdi, 8",
            "inc rsi",
            "dec ecx",
            "jnz 2b",
            "xor eax, eax",
            "cmp eax, eax",
            inout("rdi") input => _, inout("rsi") out => _,
            out("rax") _, out("rcx") _,
            options(nostack),
        );
    }
}
