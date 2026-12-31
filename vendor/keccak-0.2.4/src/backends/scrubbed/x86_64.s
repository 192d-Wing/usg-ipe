# SysV AMD64
# rdi state, rsi round constants, rdx count, rcx cycle table, r8d mode
# 40 bytes of secret scratch, followed by the public cycle pointer
    sub rsp, 48
    mov [rsp + 40], rcx
    test rdx, rdx
    jz 9f
1:
    # Theta: compute all five column parities before changing any lane.
    xor r10d, r10d
2:
    mov rax, [rdi + r10]
    xor rax, [rdi + r10 + 40]
    xor rax, [rdi + r10 + 80]
    xor rax, [rdi + r10 + 120]
    xor rax, [rdi + r10 + 160]
    mov [rsp + r10], rax
    add r10, 8
    cmp r10, 40
    jne 2b

    xor r10d, r10d
    mov r9d, 32
    mov r11d, 8
3:
    mov rax, [rsp + r11]
    rol rax, 1
    xor rax, [rsp + r9]
    xor [rdi + r10], rax
    xor [rdi + r10 + 40], rax
    xor [rdi + r10 + 80], rax
    xor [rdi + r10 + 120], rax
    xor [rdi + r10 + 160], rax
    mov r9, r10
    add r10, 8
    add r11, 8
    cmp r11, 40
    jb 4f
    xor r11d, r11d
4:
    cmp r10, 40
    jne 3b

    # Rho and pi: follow the 24-lane cycle, keeping one displaced value.
    mov r9, [rdi + 8]
    xor r10d, r10d
5:
    mov rax, [rsp + 40]
    movzx r11d, byte ptr [rax + 2*r10]
    movzx ecx, byte ptr [rax + 2*r10 + 1]
    mov rax, [rdi + r11]
    rol r9, cl
    mov [rdi + r11], r9
    mov r9, rax
    inc r10
    cmp r10, 24
    jne 5b

    # Chi: preserve one original row, then update its five lanes.
    xor r10d, r10d
6:
    mov rax, [rdi + r10]
    mov [rsp], rax
    mov rax, [rdi + r10 + 8]
    mov [rsp + 8], rax
    mov rax, [rdi + r10 + 16]
    mov [rsp + 16], rax
    mov rax, [rdi + r10 + 24]
    mov [rsp + 24], rax
    mov rax, [rdi + r10 + 32]
    mov [rsp + 32], rax

    .macro usg_keccak_chi_x86 current, next, after
    mov rax, [rsp + \current]
    mov r9, [rsp + \next]
    mov r11, [rsp + \after]
    cmp r8d, 2
    je .Lkeccak_x86_avx\@
    test r8d, r8d
    jnz .Lkeccak_x86_bmi\@
    not r9
    and r9, r11
    xor rax, r9
    jmp .Lkeccak_x86_write\@
.Lkeccak_x86_bmi\@:
    andn r9, r9, r11
    xor rax, r9
    jmp .Lkeccak_x86_write\@
.Lkeccak_x86_avx\@:
    vmovq xmm0, rax
    vmovq xmm1, r9
    vmovq xmm2, r11
    # 0xd2 is a ^ (~b & c) in a,b,c truth-table order.
    vpternlogq xmm0, xmm1, xmm2, 0xd2
    vmovq rax, xmm0
.Lkeccak_x86_write\@:
    mov [rdi + r10 + \current], rax
    .endm

    usg_keccak_chi_x86 0, 8, 16
    usg_keccak_chi_x86 8, 16, 24
    usg_keccak_chi_x86 16, 24, 32
    usg_keccak_chi_x86 24, 32, 0
    usg_keccak_chi_x86 32, 0, 8
    .purgem usg_keccak_chi_x86

    add r10, 40
    cmp r10, 200
    jne 6b

    # Iota.
    mov rax, [rsi]
    xor [rdi], rax
    add rsi, 8
    dec rdx
    jne 1b
9:
    cmp r8d, 2
    jne 8f
    # VEX.128 zero idioms also clear the upper portions of ZMM0–2.
    vpxor xmm0, xmm0, xmm0
    vpxor xmm1, xmm1, xmm1
    vpxor xmm2, xmm2, xmm2
8:
    xor eax, eax
    mov [rsp], rax
    mov [rsp + 8], rax
    mov [rsp + 16], rax
    mov [rsp + 24], rax
    mov [rsp + 32], rax
    xor r9d, r9d
    xor r11d, r11d
    add rsp, 48
    ret
