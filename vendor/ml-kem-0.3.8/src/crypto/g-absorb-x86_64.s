    // rdi: zeroed owner. rsi: first 32 bytes. rdx: tail. rcx: public length.
    .irp offset,0,8,16,24
    mov rax, [rsi + \offset]
    mov [rdi + \offset], rax
    .endr
    mov r8, 0x8000000000000000
    cmp rcx, 32
    jne 2f
    .irp offset,0,8,16,24
    mov rax, [rdx + \offset]
    mov [rdi + 32 + \offset], rax
    .endr
    or r8, 6
    jmp 3f
2:
    movzx eax, byte ptr [rdx]
    or eax, 0x600
    mov [rdi + 32], rax
3:
    mov [rdi + 64], r8
    xor eax, eax
    cmp eax, eax
    ret
