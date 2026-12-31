# SysV AMD64: rdi/rsi coefficients, rdx hint, rcx weight, r8 norm flag.
    mov eax, [rsi]
    mov r9d, {modulus}
    sub r9d, eax
    cmp eax, r9d
    cmovb r9d, eax
    cmp r9d, {gamma2}
    setb r9b
    and [r8], r9b

    mov r10d, [rdi]
    add eax, r10d
    lea r9d, [rax - {modulus}]
    test r9d, r9d
    cmovns eax, r9d

    # HighBits uses floor((x + gamma2 - 1) / (512 * 1023)).
    # After shifting by nine, v = 1024h + l, with h <= 16.
    # floor(v / 1023) = (v + 1 + h) >> 10 on this range.
    .macro ml_dsa_high_bits word
    add \word, {bias}
    shr \word, 9
    mov r9d, \word
    shr r9d, 10
    lea \word, [\word + r9d + 1]
    shr \word, 10
    .endm
    ml_dsa_high_bits eax
    ml_dsa_high_bits r10d
    .purgem ml_dsa_high_bits

    # Comparing modulo 16 only needs the low four bits of the XOR.
    xor eax, r10d
    test eax, 15
    setne al
    movzx eax, al
    mov [rdx], al
    add [rcx], rax

    xor eax, eax
    xor r9d, r9d
    xor r10d, r10d
    # CMP defines all arithmetic flags, including AF.
    cmp eax, eax
    ret
