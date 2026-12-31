.text
.globl probe_keccak
.type probe_keccak, @function

#if defined(__x86_64__)
.intel_syntax noprefix
probe_keccak:
    # Reserve and preload the callee's scratch, then restore call alignment.
    sub rsp, 72
    mov qword ptr [rsp + 8], -1
    mov qword ptr [rsp + 16], -1
    mov qword ptr [rsp + 24], -1
    mov qword ptr [rsp + 32], -1
    mov qword ptr [rsp + 40], -1
    add rsp, 64
    mov [rsp], r9d
    cmp r9d, 2
    jne 1f
    vpternlogd zmm0, zmm0, zmm0, 0xff
    vpternlogd zmm1, zmm1, zmm1, 0xff
    vpternlogd zmm2, zmm2, zmm2, 0xff
1:
    mov rax, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov rcx, r8
    mov r8d, r9d
    mov r9, -1
    mov r11, -1
    call rax

    or rax, r9
    or rax, r11
    cmp dword ptr [rsp], 2
    jne 2f
    vpord zmm0, zmm0, zmm1
    vpord zmm0, zmm0, zmm2
    vptestmd k1, zmm0, zmm0
    kmovw ecx, k1
    or rax, rcx
    vzeroupper
2:
    sub rsp, 64
    or rax, [rsp + 8]
    or rax, [rsp + 16]
    or rax, [rsp + 24]
    or rax, [rsp + 32]
    or rax, [rsp + 40]
    add rsp, 72
    ret

#elif defined(__aarch64__)
probe_keccak:
    # Save the caller's LR and preload the callee's 40-byte scratch row.
    sub sp, sp, #64
    stp x30, x5, [sp, #48]
    mov x7, #-1
    stp x7, x7, [sp]
    stp x7, x7, [sp, #16]
    str x7, [sp, #32]
    add sp, sp, #48
    movi v0.16b, #255
    movi v1.16b, #255
    movi v2.16b, #255
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x8, #-1
    mov x11, #-1
    blr x16

    orr x0, x7, x8
    orr x0, x0, x11
    ldp x30, x5, [sp]
    cbz x5, 1f
    orr v0.16b, v0.16b, v1.16b
    orr v0.16b, v0.16b, v2.16b
    umov x7, v0.d[0]
    umov x8, v0.d[1]
    orr x0, x0, x7
    orr x0, x0, x8
1:
    sub sp, sp, #48
    ldp x7, x8, [sp]
    orr x0, x0, x7
    orr x0, x0, x8
    ldp x7, x8, [sp, #16]
    orr x0, x0, x7
    orr x0, x0, x8
    ldr x7, [sp, #32]
    orr x0, x0, x7
    add sp, sp, #64
    ret
#endif
.size probe_keccak, .-probe_keccak
.section .note.GNU-stack,"",%progbits
