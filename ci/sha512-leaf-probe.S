.text
.globl probe_sha512_portable
.type probe_sha512_portable, %function
.globl probe_sha512_hardware
.type probe_sha512_hardware, %function

#if defined(__x86_64__)
.intel_syntax noprefix
probe_sha512_portable:
probe_sha512_hardware:
    # The x86 leaf uses the same fixed frame in scalar and AVX2 modes.
    sub rsp, 728
    mov r10d, 88
1:
    mov qword ptr [rsp + 8*r10], -1
    dec r10d
    jne 1b
    add rsp, 720
    mov [rsp], r8d
    cmp r8d, 2
    je 2f
    test r8d, r8d
    je 3f
    vpcmpeqd ymm0, ymm0, ymm0
    jmp 3f
2:
    vpternlogd zmm0, zmm0, zmm0, 0xff
3:
    mov rax, rdi
    mov rdi, rsi
    mov rsi, rdx
    mov rdx, rcx
    mov ecx, r8d
    call rax

    or rax, r8
    or rax, r9
    or rax, r10
    or rax, r11
    sub rsp, 720
    mov ecx, 88
4:
    or rax, [rsp + 8*rcx]
    dec ecx
    jne 4b
    add rsp, 720
    cmp dword ptr [rsp], 2
    je 5f
    cmp dword ptr [rsp], 0
    je 6f
    vptest ymm0, ymm0
    setne cl
    movzx ecx, cl
    or rax, rcx
    jmp 6f
5:
    vptestmd k1, zmm0, zmm0
    kmovw ecx, k1
    or rax, rcx
6:
    add rsp, 8
    ret
.size probe_sha512_portable, .-probe_sha512_portable
.size probe_sha512_hardware, .-probe_sha512_hardware

#elif defined(__aarch64__)
probe_sha512_portable:
    sub sp, sp, #656
    add x12, sp, #640
    str x30, [x12]
    mov x4, #-1
    mov x5, #40
    mov x6, sp
1:
    stp x4, x4, [x6], #16
    subs x5, x5, #1
    b.ne 1b
    mov sp, x12
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    blr x16

    mov x0, xzr
    .irp reg, x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15
    orr x0, x0, \reg
    .endr
    ldr x30, [sp]
    sub sp, sp, #640
    mov x5, #40
    mov x6, sp
2:
    ldp x7, x8, [x6], #16
    orr x0, x0, x7
    orr x0, x0, x8
    subs x5, x5, #1
    b.ne 2b
    add sp, sp, #656
    ret
.size probe_sha512_portable, .-probe_sha512_portable

probe_sha512_hardware:
    str x30, [sp, #-16]!
    .irp reg, 0,1,2,3,4,5,6,7,16,17,18,19,20,21,22,23,24,25,26,27
    movi v\reg\().16b, #255
    .endr
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    blr x16

    .irp reg, 1,2,3,4,5,6,7,16,17,18,19,20,21,22,23,24,25,26,27
    orr v0.16b, v0.16b, v\reg\().16b
    .endr
    umov x0, v0.d[0]
    umov x1, v0.d[1]
    orr x0, x0, x1
    ldr x30, [sp], #16
    ret
.size probe_sha512_hardware, .-probe_sha512_hardware
#endif
.section .note.GNU-stack,"",%progbits
