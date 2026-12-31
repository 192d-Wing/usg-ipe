    mov ecx, edx
    mov r11d, 1
    shl r11d, cl
    dec r11d
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
2:
    movzx eax, word ptr [rdi+2*r8]
    mov ecx, edx
    shl eax, cl
    add eax, 1665
    imul rax, rax, 5160669
    shr rax, 34
    and eax, r11d
    mov ecx, r10d
    shl eax, cl
    or r9d, eax
    add r10d, edx
3:
    cmp r10d, 8
    jb 4f
    mov byte ptr [rsi], r9b
    inc rsi
    shr r9d, 8
    sub r10d, 8
    jmp 3b
4:
    inc r8d
    cmp r8d, 256
    jb 2b
    xor eax, eax
    xor r9d, r9d
    cmp eax, eax
    ret
