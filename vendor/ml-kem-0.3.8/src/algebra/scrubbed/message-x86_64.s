    xor r8d, r8d
2:
    mov ecx, r8d
    and ecx, 7
    mov r9d, r8d
    shr r9d, 3
    movzx eax, byte ptr [rsi+r9]
    shr eax, cl
    and eax, 1
    imul eax, eax, 1665
    movzx edx, word ptr [rdi+2*r8]
    add eax, edx
    sub eax, 3329
    mov edx, eax
    sar edx, 31
    and edx, 3329
    add eax, edx
    mov word ptr [rdi+2*r8], ax
    inc r8d
    cmp r8d, 256
    jb 2b
    xor eax, eax
    xor edx, edx
    cmp eax, eax
    ret
