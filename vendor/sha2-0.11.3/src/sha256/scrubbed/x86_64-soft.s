# SysV AMD64. rdi = state, rsi = block, rdx = constants.
# Stack holds W[0..64] (256 bytes), followed by a..h (32 bytes).
    sub rsp, 288
    xor ecx, ecx
1:
    mov eax, [rsi + 4*rcx]
    bswap eax
    mov [rsp + 4*rcx], eax
    inc ecx
    cmp ecx, 16
    jne 1b
2:
    mov eax, [rsp + 4*rcx - 60]
    mov r8d, eax
    mov r9d, eax
    ror eax, 7
    ror r8d, 18
    shr r9d, 3
    xor eax, r8d
    xor eax, r9d
    mov r10d, eax

    mov eax, [rsp + 4*rcx - 8]
    mov r8d, eax
    mov r9d, eax
    ror eax, 17
    ror r8d, 19
    shr r9d, 10
    xor eax, r8d
    xor eax, r9d
    add eax, r10d
    add eax, [rsp + 4*rcx - 28]
    add eax, [rsp + 4*rcx - 64]
    mov [rsp + 4*rcx], eax
    inc ecx
    cmp ecx, 64
    jne 2b

    .irp offset, 0,8,16,24
    mov rax, [rdi + \offset]
    mov [rsp + 256 + \offset], rax
    .endr
    xor esi, esi
3:
    # T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t].
    mov eax, [rsp + 272]
    mov r8d, eax
    mov r9d, eax
    mov r10d, eax
    ror r8d, 6
    ror r9d, 11
    ror r10d, 25
    xor r8d, r9d
    xor r8d, r10d
    mov r9d, [rsp + 276]
    xor r9d, [rsp + 280]
    and r9d, eax
    xor r9d, [rsp + 280]
    add r8d, r9d
    add r8d, [rsp + 284]
    add r8d, [rdx + 4*rsi]
    add r8d, [rsp + 4*rsi]

    # T2 = Sigma0(a) + Maj(a, b, c).
    mov eax, [rsp + 256]
    mov r9d, eax
    mov r10d, eax
    mov r11d, eax
    ror r9d, 2
    ror r10d, 13
    ror r11d, 22
    xor r9d, r10d
    xor r9d, r11d
    mov r10d, [rsp + 260]
    mov r11d, r10d
    xor r10d, eax
    and r10d, [rsp + 264]
    and r11d, eax
    xor r10d, r11d
    add r9d, r10d
    add r9d, r8d
    add r8d, [rsp + 268]

    .irp offset, 284,280,276,268,264,260
    mov eax, [rsp + \offset - 4]
    mov [rsp + \offset], eax
    .endr
    mov [rsp + 272], r8d
    mov [rsp + 256], r9d
    inc esi
    cmp esi, 64
    jne 3b

    .irp offset, 0,4,8,12,16,20,24,28
    mov eax, [rsp + 256 + \offset]
    add [rdi + \offset], eax
    .endr

    # SysV guarantees a clear direction flag. Wipe all 36 scratch qwords.
    xor eax, eax
    mov ecx, 36
    mov rdi, rsp
    rep stosq
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    add rsp, 288
    ret
