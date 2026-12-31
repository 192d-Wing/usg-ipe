    // Compare every byte and keep the equality mask inside the leaf.
    xor r9d, r9d
    xor r10d, r10d
    test r8, r8
    jz 3f
2:
    movzx eax, byte ptr [rdx+r9]
    xor al, byte ptr [rcx+r9]
    or r10d, eax
    inc r9
    cmp r9, r8
    jb 2b
3:
    neg r10d
    sbb r10d, r10d
    not r10d
    xor r9d, r9d
4:
    movzx eax, byte ptr [rsi+r9]
    movzx r11d, byte ptr [rdi+r9]
    xor eax, r11d
    and eax, r10d
    xor eax, r11d
    mov byte ptr [rdi+r9], al
    inc r9d
    cmp r9d, 32
    jb 4b
    xor eax, eax
    xor r10d, r10d
    xor r11d, r11d
    cmp eax, eax
    ret
