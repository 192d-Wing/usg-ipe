# SysV AMD64. rdi = state, rsi = block, rdx = constants, ecx = AVX/OS usable.
# XMM0 is the implicit message operand. XMM1/2 hold ABEF/CDGH, XMM3..6
# the schedule, XMM7/8 the feed-forward state, and XMM9 is scratch.
    movdqu xmm1, [rdi]
    movdqu xmm2, [rdi + 16]
    pshufd xmm1, xmm1, 0xb1
    pshufd xmm2, xmm2, 0x1b
    movdqa xmm9, xmm1
    palignr xmm1, xmm2, 8
    pblendw xmm2, xmm9, 0xf0
    movdqa xmm7, xmm1
    movdqa xmm8, xmm2

    # Public word-endian shuffle mask.
    movabs rax, 0x0405060700010203
    movq xmm10, rax
    movabs rax, 0x0c0d0e0f08090a0b
    pinsrq xmm10, rax, 1
    movdqu xmm3, [rsi]
    movdqu xmm4, [rsi + 16]
    movdqu xmm5, [rsi + 32]
    movdqu xmm6, [rsi + 48]
    .irp reg, xmm3,xmm4,xmm5,xmm6
    pshufb \reg, xmm10
    .endr

    .macro usg_sha256_round_x86 idx, word
    movdqu xmm0, [rdx + \idx]
    paddd xmm0, \word
    sha256rnds2 xmm2, xmm1, xmm0
    pshufd xmm0, xmm0, 0x0e
    sha256rnds2 xmm1, xmm2, xmm0
    .endm

    .macro usg_sha256_schedule_x86 idx, w0, w1, w2, w3
    sha256msg1 \w0, \w1
    movdqa xmm9, \w3
    palignr xmm9, \w2, 4
    paddd \w0, xmm9
    sha256msg2 \w0, \w3
    usg_sha256_round_x86 \idx, \w0
    .endm

    usg_sha256_round_x86 0, xmm3
    usg_sha256_round_x86 16, xmm4
    usg_sha256_round_x86 32, xmm5
    usg_sha256_round_x86 48, xmm6
    .irp group, 64,128,192
    usg_sha256_schedule_x86 \group, xmm3, xmm4, xmm5, xmm6
    usg_sha256_schedule_x86 \group+16, xmm4, xmm5, xmm6, xmm3
    usg_sha256_schedule_x86 \group+32, xmm5, xmm6, xmm3, xmm4
    usg_sha256_schedule_x86 \group+48, xmm6, xmm3, xmm4, xmm5
    .endr
    .purgem usg_sha256_schedule_x86
    .purgem usg_sha256_round_x86

    paddd xmm1, xmm7
    paddd xmm2, xmm8
    pshufd xmm1, xmm1, 0x1b
    pshufd xmm2, xmm2, 0xb1
    movdqa xmm9, xmm1
    pblendw xmm1, xmm2, 0xf0
    palignr xmm2, xmm9, 8
    movdqu [rdi], xmm1
    movdqu [rdi + 16], xmm2

    # Clear every used low lane on SSE-only hosts. When AVX state is usable,
    # VEX.128 clears the full architectural width of the same registers.
    test ecx, ecx
    jz 1f
    .irp reg, xmm0,xmm1,xmm2,xmm3,xmm4,xmm5,xmm6,xmm7,xmm8,xmm9
    vpxor \reg, \reg, \reg
    .endr
    ret
1:
    .irp reg, xmm0,xmm1,xmm2,xmm3,xmm4,xmm5,xmm6,xmm7,xmm8,xmm9
    pxor \reg, \reg
    .endr
    ret
