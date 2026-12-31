#if defined(__x86_64__)
.intel_syntax noprefix
.text
.globl probe_ml_kem_arithmetic
.type probe_ml_kem_arithmetic, @function
probe_ml_kem_arithmetic:
    sub rsp, 8
    mov r11, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, r8
    call r11
    or rax, r9
    or rax, r10
    or rax, r11
    add rsp, 8
    ret
.size probe_ml_kem_arithmetic, .-probe_ml_kem_arithmetic
#elif defined(__aarch64__)
.text
.globl probe_ml_kem_arithmetic
.type probe_ml_kem_arithmetic, %function
probe_ml_kem_arithmetic:
    str x30, [sp, #-16]!
    mov x11, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    blr x11
    orr x0, x7, x8
    orr x0, x0, x9
    orr x0, x0, x10
    ldr x30, [sp], #16
    ret
.size probe_ml_kem_arithmetic, .-probe_ml_kem_arithmetic
#endif
.section .note.GNU-stack,"",%progbits
