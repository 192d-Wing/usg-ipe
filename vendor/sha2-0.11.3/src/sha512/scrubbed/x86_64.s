# SysV AMD64. rdi = state, rsi = block, rdx = constants, ecx = use AVX2.
# Stack holds W[0..80] (640 bytes), followed by a..h (64 bytes).
    sub rsp, 704
    test ecx, ecx
    jz 4f
    # AVX2 preloads four groups in their big-endian word order. Only YMM0
    # contains message data. Clear the full vector before the scalar rounds.
    movabs rax, 0x0001020304050607
    vmovq xmm1, rax
    movabs rax, 0x08090a0b0c0d0e0f
    vpinsrq xmm1, xmm1, rax, 1
    vinserti128 ymm1, ymm1, xmm1, 1
    .irp offset, 0,32,64,96
    vmovdqu ymm0, [rsi + \offset]
    vpshufb ymm0, ymm0, ymm1
    vmovdqu [rsp + \offset], ymm0
    .endr
    vpxor xmm0, xmm0, xmm0
    vpxor xmm1, xmm1, xmm1
    mov ecx, 16
    jmp 2f
4:
    xor ecx, ecx
1:
    mov rax, [rsi + 8*rcx]
    bswap rax
    mov [rsp + 8*rcx], rax
    inc ecx
    cmp ecx, 16
    jne 1b
2:
    mov rax, [rsp + 8*rcx - 120]
    mov r8, rax
    mov r9, rax
    ror rax, 1
    ror r8, 8
    shr r9, 7
    xor rax, r8
    xor rax, r9
    mov r10, rax

    mov rax, [rsp + 8*rcx - 16]
    mov r8, rax
    mov r9, rax
    ror rax, 19
    ror r8, 61
    shr r9, 6
    xor rax, r8
    xor rax, r9
    add rax, r10
    add rax, [rsp + 8*rcx - 56]
    add rax, [rsp + 8*rcx - 128]
    mov [rsp + 8*rcx], rax
    inc ecx
    cmp ecx, 80
    jne 2b

    .irp offset, 0,8,16,24,32,40,48,56
    mov rax, [rdi + \offset]
    mov [rsp + 640 + \offset], rax
    .endr
    xor esi, esi
3:
    # T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t].
    mov rax, [rsp + 672]
    mov r8, rax
    mov r9, rax
    mov r10, rax
    ror r8, 14
    ror r9, 18
    ror r10, 41
    xor r8, r9
    xor r8, r10
    mov r9, [rsp + 680]
    xor r9, [rsp + 688]
    and r9, rax
    xor r9, [rsp + 688]
    add r8, r9
    add r8, [rsp + 696]
    add r8, [rdx + 8*rsi]
    add r8, [rsp + 8*rsi]

    # T2 = Sigma0(a) + Maj(a, b, c).
    mov rax, [rsp + 640]
    mov r9, rax
    mov r10, rax
    mov r11, rax
    ror r9, 28
    ror r10, 34
    ror r11, 39
    xor r9, r10
    xor r9, r11
    mov r10, [rsp + 648]
    mov r11, r10
    xor r10, rax
    and r10, [rsp + 656]
    and r11, rax
    xor r10, r11
    add r9, r10
    add r9, r8
    add r8, [rsp + 664]

    .irp offset, 696,688,680,664,656,648
    mov rax, [rsp + \offset - 8]
    mov [rsp + \offset], rax
    .endr
    mov [rsp + 672], r8
    mov [rsp + 640], r9
    inc esi
    cmp esi, 80
    jne 3b

    .irp offset, 0,8,16,24,32,40,48,56
    mov rax, [rsp + 640 + \offset]
    add [rdi + \offset], rax
    .endr

    # SysV guarantees a clear direction flag. Wipe all 88 scratch qwords.
    xor eax, eax
    mov ecx, 88
    mov rdi, rsp
    rep stosq
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    add rsp, 704
    ret
