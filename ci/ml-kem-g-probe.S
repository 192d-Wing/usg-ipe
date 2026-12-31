#if defined(__x86_64__)
.intel_syntax noprefix
.text
.globl probe_g_absorb
.type probe_g_absorb,@function
probe_g_absorb:
    sub rsp, 8
    mov r10, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, r8
    call r10
    add rsp, 8
    ret
.size probe_g_absorb, .-probe_g_absorb
.globl probe_g_split
.type probe_g_split,@function
probe_g_split:
    sub rsp, 8
    mov r10, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    call r10
    add rsp, 8
    ret
.size probe_g_split, .-probe_g_split
#elif defined(__aarch64__)
.text
.globl probe_g_absorb
.type probe_g_absorb, %function
probe_g_absorb:
    str x30, [sp, #-16]!
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    blr x9
    orr x0, x4, x5
    ldr x30, [sp], #16
    ret
.size probe_g_absorb, .-probe_g_absorb
.globl probe_g_split
.type probe_g_split, %function
probe_g_split:
    str x30, [sp, #-16]!
    mov x9, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    blr x9
    orr x0, x3, x4
    ldr x30, [sp], #16
    ret
.size probe_g_split, .-probe_g_split
#endif
.section .note.GNU-stack,"",%progbits
