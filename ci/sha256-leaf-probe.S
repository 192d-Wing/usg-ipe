.text
.globl probe_sha256_portable
.type probe_sha256_portable, %function
.globl probe_sha256_hardware
.type probe_sha256_hardware, %function

#if defined(__x86_64__)
.intel_syntax noprefix
probe_sha256_portable:
    # Reserve the leaf's 288-byte frame plus call/return alignment. Seed
    # the scratch with nonzero words, then release that area before the call.
    sub rsp, 312
    mov r10d, 36
1:
    mov qword ptr [rsp + 8*r10], -1
    dec r10d
    jne 1b
    add rsp, 304
    mov rax, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    call rax

    or rax, rcx
    or rax, r8
    or rax, r9
    or rax, r10
    or rax, r11
    sub rsp, 304
    mov ecx, 36
2:
    or rax, [rsp + 8*rcx]
    dec ecx
    jne 2b
    add rsp, 312
    ret
.size probe_sha256_portable, .-probe_sha256_portable

probe_sha256_hardware:
    sub rsp, 8
    mov [rsp], r8d
    cmp r8d, 2
    je 3f
    test r8d, r8d
    jnz 2f
    .irp reg, xmm0,xmm1,xmm2,xmm3,xmm4,xmm5,xmm6,xmm7,xmm8,xmm9
    pcmpeqd \reg, \reg
    .endr
    jmp 4f
2:
    # AVX works here even when AVX2 is unavailable.
    .irp reg, ymm0,ymm1,ymm2,ymm3,ymm4,ymm5,ymm6,ymm7,ymm8,ymm9
    vxorps \reg, \reg, \reg
    vcmpps \reg, \reg, \reg, 0x0f
    .endr
    jmp 4f
3:
    .irp reg, zmm0,zmm1,zmm2,zmm3,zmm4,zmm5,zmm6,zmm7,zmm8,zmm9
    vpternlogd \reg, \reg, \reg, 0xff
    .endr
4:
    mov rax, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov ecx, r8d
    call rax

    xor eax, eax
    cmp dword ptr [rsp], 2
    je 6f
    cmp dword ptr [rsp], 0
    jne 5f
    .irp reg, xmm1,xmm2,xmm3,xmm4,xmm5,xmm6,xmm7,xmm8,xmm9
    por xmm0, \reg
    .endr
    ptest xmm0, xmm0
    setne al
    jmp 7f
5:
    .irp reg, ymm1,ymm2,ymm3,ymm4,ymm5,ymm6,ymm7,ymm8,ymm9
    vorps ymm0, ymm0, \reg
    .endr
    vptest ymm0, ymm0
    setne al
    vzeroupper
    jmp 7f
6:
    .irp reg, zmm1,zmm2,zmm3,zmm4,zmm5,zmm6,zmm7,zmm8,zmm9
    vpord zmm0, zmm0, \reg
    .endr
    vptestmd k1, zmm0, zmm0
    kmovw eax, k1
    vzeroupper
7:
    add rsp, 8
    ret
.size probe_sha256_hardware, .-probe_sha256_hardware

#elif defined(__aarch64__)
probe_sha256_portable:
    sub sp, sp, #272
    str x30, [sp, #256]
    mov x4, #-1
    .irp offset, 0,16,32,48,64,80,96,112,128,144,160,176,192,208,224,240
    stp x4, x4, [sp, #\offset]
    .endr
    add sp, sp, #256
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    blr x16

    mov x0, xzr
    .irp reg, x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15
    orr x0, x0, \reg
    .endr
    sub sp, sp, #256
    .irp offset, 0,16,32,48,64,80,96,112,128,144,160,176,192,208,224,240
    ldp x4, x5, [sp, #\offset]
    orr x0, x0, x4
    orr x0, x0, x5
    .endr
    ldr x30, [sp, #256]
    add sp, sp, #272
    ret
.size probe_sha256_portable, .-probe_sha256_portable

probe_sha256_hardware:
    str x30, [sp, #-16]!
    .irp reg, 0,1,2,3,4,5,6,7,16,17
    movi v\reg\().16b, #255
    .endr
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    blr x16

    .irp reg, 1,2,3,4,5,6,7,16,17
    orr v0.16b, v0.16b, v\reg\().16b
    .endr
    umov x0, v0.d[0]
    umov x1, v0.d[1]
    orr x0, x0, x1
    ldr x30, [sp], #16
    ret
.size probe_sha256_hardware, .-probe_sha256_hardware
#endif
.section .note.GNU-stack,"",%progbits
