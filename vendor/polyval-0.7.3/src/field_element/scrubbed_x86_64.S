.text
.p2align 4
.globl polyval_portable_block
.hidden polyval_portable_block
.type polyval_portable_block,@function
polyval_portable_block:
    .cfi_startproc
    mov r8, [rdx]
    mov r9, [rdx + 8]
    mov rax, [rdi]
    mov rdx, [rdi + 8]
    xor rax, [rsi]
    xor rdx, [rsi + 8]
    xor r10d, r10d
    xor r11d, r11d
    mov ecx, 128
.Lpolyval_round:
    mov esi, eax
    and esi, 1
    neg rsi
    and rsi, r8
    xor r10, rsi
    mov esi, eax
    and esi, 1
    neg rsi
    and rsi, r9
    xor r11, rsi
    shrd rax, rdx, 1
    shr rdx, 1
    mov esi, r10d
    and esi, 1
    imul esi, esi, 225
    shl rsi, 56
    shrd r10, r11, 1
    shr r11, 1
    xor r11, rsi
    dec ecx
    jne .Lpolyval_round
    mov [rdi], r10
    mov [rdi + 8], r11
    xor eax, eax
    xor edx, edx
    xor esi, esi
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
.globl polyval_portable_return
.hidden polyval_portable_return
polyval_portable_return:
    ret
    .cfi_endproc
.size polyval_portable_block, .-polyval_portable_block
