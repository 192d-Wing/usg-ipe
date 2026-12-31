#if defined(__x86_64__)
.intel_syntax noprefix
.text
.globl probe_curve_arithmetic
.type probe_curve_arithmetic,@function
probe_curve_arithmetic:
    // ABI wrapper takes the leaf address first, operation last.
    sub rsp, 8
    mov r10, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, r8
    mov r8, r9
    mov r9d, [rsp + 16]
    call r10
    or rax, rdx
    or rax, [rsp - 16]
    or rax, [rsp - 24]
    or rax, [rsp - 32]
    or rax, [rsp - 40]
    or rax, [rsp - 48]
    add rsp, 8
    ret
.size probe_curve_arithmetic,.-probe_curve_arithmetic
#elif defined(__aarch64__)
.text
.globl probe_curve_arithmetic
.type probe_curve_arithmetic,%function
probe_curve_arithmetic:
    str x30, [sp, #-16]!
    mov x13, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov w5, w6
    blr x13
    orr x0, x8, x9
    orr x0, x0, x10
    orr x0, x0, x11
    orr x0, x0, x12
    ldr x30, [sp], #16
    ret
.size probe_curve_arithmetic,.-probe_curve_arithmetic
#endif
.section .note.GNU-stack,"",%progbits
