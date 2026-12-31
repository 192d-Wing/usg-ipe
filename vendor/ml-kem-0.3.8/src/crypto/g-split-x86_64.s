    .irp offset,0,8,16,24
    mov rax, [rdi + \offset]
    mov [rsi + \offset], rax
    mov rax, [rdi + 32 + \offset]
    mov [rdx + \offset], rax
    .endr
    xor eax, eax
    cmp eax, eax
    ret
