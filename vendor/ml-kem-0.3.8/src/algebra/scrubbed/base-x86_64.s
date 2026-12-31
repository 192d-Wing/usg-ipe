    // rdi=a, rsi=b, rdx=output, rcx=public gamma. For inputs below
    // 2^32, floor(2^32/q) gives a quotient within one of the exact value.
    .macro base_reduce
    imul r9, rax, 1290167
    shr r9, 32
    imul r9d, r9d, 3329
    sub eax, r9d
    sub eax, 3329
    mov r9d, eax
    sar r9d, 31
    and r9d, 3329
    add eax, r9d
    .endm
    xor r8d, r8d
2:
    movzx r10d, word ptr [rdi+4*r8]
    movzx r11d, word ptr [rsi+4*r8+2]
    mov eax, r11d
    imul eax, r10d
    movzx r9d, word ptr [rdi+4*r8+2]
    movzx r11d, word ptr [rsi+4*r8]
    imul r9d, r11d
    add eax, r9d
    movzx r9d, word ptr [rdx+4*r8+2]
    add eax, r9d
    base_reduce
    mov word ptr [rdx+4*r8+2], ax

    movzx eax, word ptr [rdi+4*r8+2]
    movzx r9d, word ptr [rsi+4*r8+2]
    imul eax, r9d
    base_reduce
    movzx r9d, word ptr [rcx+2*r8]
    imul eax, r9d
    imul r10d, r11d
    add eax, r10d
    movzx r9d, word ptr [rdx+4*r8]
    add eax, r9d
    base_reduce
    mov word ptr [rdx+4*r8], ax
    inc r8d
    cmp r8d, 128
    jb 2b
    xor eax, eax
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    cmp eax, eax
    ret
    .purgem base_reduce
