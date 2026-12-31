.text
.globl probe_ml_dsa_hint
.type probe_ml_dsa_hint, %function
.globl probe_ml_dsa_hint_finish
.type probe_ml_dsa_hint_finish, %function

#if defined(__x86_64__)
.intel_syntax noprefix
probe_ml_dsa_hint:
    # Incoming arguments are leaf, r, ct0, hint, weight, bound.
    sub rsp, 8
    mov r11, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, r8
    mov r8, r9
    mov rax, -1
    mov r9, -1
    mov r10, -1
    call r11

    # Sample all six arithmetic flags before any flag-setting instruction.
    pushfq
    pop r11
    and r11d, 0x8d5
    xor r11d, 0x44
    or rax, r9
    or rax, r10
    or rax, r11
    add rsp, 8
    ret
.size probe_ml_dsa_hint, .-probe_ml_dsa_hint

probe_ml_dsa_hint_finish:
    sub rsp, 8
    mov [rsp], r8
    mov r11, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov rax, -1
    call r11
    pushfq
    pop r11
    and r11d, 0x8d5
    xor r11d, 0x44
    xor rax, [rsp]
    or rax, r11
    add rsp, 8
    ret

#elif defined(__aarch64__)
probe_ml_dsa_hint:
    str x30, [sp, #-16]!
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, #-1
    mov x6, #-1
    mov x7, #-1
    mov x10, #-1
    blr x16

    mrs x11, nzcv
    eor x11, x11, #0x60000000
    orr x0, x5, x6
    orr x0, x0, x7
    orr x0, x0, x10
    orr x0, x0, x11
    ldr x30, [sp], #16
    ret
.size probe_ml_dsa_hint, .-probe_ml_dsa_hint

probe_ml_dsa_hint_finish:
    stp x30, x4, [sp, #-16]!
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, #-1
    mov x4, #-1
    blr x16
    mrs x11, nzcv
    ldp x30, x12, [sp], #16
    eor x11, x11, #0x60000000
    eor x0, x0, x12
    orr x0, x0, x3
    orr x0, x0, x4
    orr x0, x0, x11
    ret
#endif
.size probe_ml_dsa_hint_finish, .-probe_ml_dsa_hint_finish
.section .note.GNU-stack,"",%progbits
