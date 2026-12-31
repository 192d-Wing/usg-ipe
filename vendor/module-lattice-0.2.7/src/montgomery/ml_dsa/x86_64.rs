use super::Q;
use core::arch::asm;

// Multiply a signed lane by the public Montgomery factor. The separately
// rounded high halves are the Lane::fqmul operation.
macro_rules! multiply {
    () => {
        "mov r10d, eax
         imul r10d, r8d
         movsxd r10, r10d
         imul r10, {q}
         movsxd rax, eax
         imul rax, rdx
         sar rax, 32
         sar r10, 32
         sub eax, r10d"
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
            "mov r9d, [rdi]",
            "mov eax, [rsi]",
            ".if {inverse}",
            "lea r10d, [rax + r9]",
            "lea r11d, [r10 + 4194304]",
            "sar r11d, 23",
            "imul r11d, r11d, {q}",
            "sub r10d, r11d",
            "mov [rdi], r10d",
            "sub eax, r9d",
            ".endif",
            multiply!(),
            ".if {inverse}",
            "mov [rsi], eax",
            ".else",
            "mov r10d, r9d",
            "sub r10d, eax",
            "mov [rsi], r10d",
            "add r9d, eax",
            "mov [rdi], r9d",
            ".endif",
            "add rdi, 4",
            "add rsi, 4",
            "dec rcx",
            "jnz 2b",
            "xor eax, eax",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "cmp eax, eax",
            inverse = const INVERSE as u32, q = const Q,
            inout("rdi") left => _, inout("rsi") right => _, inout("rcx") len => _,
            in("rdx") i64::from(zeta), in("r8d") zeta_qinv,
            out("rax") _, out("r9") _, out("r10") _, out("r11") _,
            options(nostack),
        );
    }
}

// COPY uses an unchanged lane. FINISH without scaling uses the same bounded
// reduction as MontgomeryField::reduce, followed by canonicalization.
pub(super) unsafe fn finish<const FINISH: bool, const SCALE: bool>(
    out: *mut u32,
    input: *const u32,
    scale: i32,
    scale_qinv: i32,
) {
    // SAFETY: The caller covers both rows.
    unsafe {
        asm!(
            "mov ecx, 256",
            "2:",
            "mov eax, [rsi]",
            ".if {finish}",
            ".if {scale}",
            multiply!(),
            ".else",
            "lea r10d, [rax + 4194304]",
            "sar r10d, 23",
            "imul r10d, r10d, {q}",
            "sub eax, r10d",
            ".endif",
            "mov r10d, eax",
            "sar r10d, 31",
            "and r10d, {q}",
            "add eax, r10d",
            ".endif",
            "mov [rdi], eax",
            "add rdi, 4",
            "add rsi, 4",
            "dec ecx",
            "jnz 2b",
            "xor eax, eax",
            "xor r10d, r10d",
            "cmp eax, eax",
            finish = const FINISH as u32, scale = const SCALE as u32, q = const Q,
            inout("rdi") out => _, inout("rsi") input => _,
            in("rdx") i64::from(scale), in("r8d") scale_qinv,
            out("rax") _, out("rcx") _, out("r10") _,
            options(nostack),
        );
    }
}

pub(super) unsafe fn accumulate(out: *mut i32, lhs: *const u32, rhs: *const u32, qinv: i32) {
    // SAFETY: The caller covers all three rows.
    unsafe {
        asm!(
            "mov r8d, 256",
            "2:",
            "movsxd rax, dword ptr [rsi]",
            "movsxd r9, dword ptr [rdx]",
            "imul rax, r9",
            "mov r9d, eax",
            "imul r9d, ecx",
            "movsxd r9, r9d",
            "imul r9, {q}",
            "sub rax, r9",
            "sar rax, 32",
            "add [rdi], eax",
            "add rdi, 4",
            "add rsi, 4",
            "add rdx, 4",
            "dec r8d",
            "jnz 2b",
            "xor eax, eax",
            "xor r9d, r9d",
            "cmp eax, eax",
            q = const Q, in("ecx") qinv,
            inout("rdi") out => _, inout("rsi") lhs => _, inout("rdx") rhs => _,
            out("rax") _, out("r8") _, out("r9") _,
            options(nostack),
        );
    }
}
