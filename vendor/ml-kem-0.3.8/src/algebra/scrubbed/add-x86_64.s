    xor ecx, ecx
2:
    movzx eax, word ptr [rdi+2*rcx]
    movzx r8d, word ptr [rsi+2*rcx]
    test edx, edx
    jnz 3f
    add eax, r8d
    sub eax, 3329
    jmp 4f
3:
    sub eax, r8d
4:
    mov r8d, eax
    sar r8d, 31
    and r8d, 3329
    add eax, r8d
    mov word ptr [rdi+2*rcx], ax
    inc ecx
    cmp ecx, 256
    jb 2b
    xor eax, eax
    xor r8d, r8d
    cmp eax, eax
    ret
