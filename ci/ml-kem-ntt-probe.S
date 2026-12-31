#if defined(__x86_64__)
.intel_syntax noprefix
.text
.globl probe_ml_kem_ntt
.type probe_ml_kem_ntt, @function
probe_ml_kem_ntt:
    sub rsp, 8
    mov r9, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov ecx, r8d
    call r9
    or rax, rcx
    or rax, rdx
    or rax, rdi
    or rax, [rsp - 16]
    or rax, [rsp - 24]
    or rax, [rsp - 32]
    or rax, [rsp - 40]
    or rax, [rsp - 48]
    add rsp, 8
    ret
.size probe_ml_kem_ntt, .-probe_ml_kem_ntt
#elif defined(__aarch64__)
.text
.globl probe_ml_kem_ntt
.type probe_ml_kem_ntt, %function
probe_ml_kem_ntt:
    str x30, [sp, #-16]!
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov w3, w4
    blr x9
    orr x0, x11, x12
    orr x0, x0, x13
    orr x0, x0, x14
    ldr x30, [sp], #16
    ret
.size probe_ml_kem_ntt, .-probe_ml_kem_ntt
#endif
.section .note.GNU-stack,"",%progbits
