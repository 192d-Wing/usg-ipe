// AAPCS64. x0 = state, x1 = block, x2 = constants.
// Stack holds W[0..64]. Working state a..h stays in w4..w11.
    sub sp, sp, #256
    mov x3, #0
1:
    ldr w4, [x1, x3, lsl #2]
    rev w4, w4
    str w4, [sp, x3, lsl #2]
    add x3, x3, #1
    cmp x3, #16
    b.ne 1b

    add x1, sp, #64
    mov x3, #48
2:
    ldur w4, [x1, #-60]
    ror w5, w4, #7
    eor w5, w5, w4, ror #18
    eor w5, w5, w4, lsr #3

    ldur w4, [x1, #-8]
    ror w6, w4, #17
    eor w6, w6, w4, ror #19
    eor w6, w6, w4, lsr #10
    ldur w7, [x1, #-28]
    ldur w8, [x1, #-64]
    add w5, w5, w6
    add w5, w5, w7
    add w5, w5, w8
    str w5, [x1], #4
    subs x3, x3, #1
    b.ne 2b

    ldp w4, w5, [x0]
    ldp w6, w7, [x0, #8]
    ldp w8, w9, [x0, #16]
    ldp w10, w11, [x0, #24]
    mov x3, #0
3:
    // T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t].
    ror w12, w8, #6
    eor w12, w12, w8, ror #11
    eor w12, w12, w8, ror #25
    eor w13, w9, w10
    and w13, w13, w8
    eor w13, w13, w10
    ldr w14, [sp, x3, lsl #2]
    ldr w15, [x2, x3, lsl #2]
    add w12, w12, w13
    add w12, w12, w11
    add w12, w12, w14
    add w12, w12, w15

    // T2 = Sigma0(a) + Maj(a, b, c).
    ror w13, w4, #2
    eor w13, w13, w4, ror #13
    eor w13, w13, w4, ror #22
    eor w14, w4, w5
    and w14, w14, w6
    and w15, w4, w5
    eor w14, w14, w15
    add w13, w13, w14

    mov w11, w10
    mov w10, w9
    mov w9, w8
    add w8, w7, w12
    mov w7, w6
    mov w6, w5
    mov w5, w4
    add w4, w12, w13
    add x3, x3, #1
    cmp x3, #64
    b.ne 3b

    .macro usg_sha256_add_arm offset, first, second
    ldp w12, w13, [x0, #\offset]
    add w12, w12, \first
    add w13, w13, \second
    stp w12, w13, [x0, #\offset]
    .endm
    usg_sha256_add_arm 0, w4, w5
    usg_sha256_add_arm 8, w6, w7
    usg_sha256_add_arm 16, w8, w9
    usg_sha256_add_arm 24, w10, w11
    .purgem usg_sha256_add_arm

    .irp offset, 0,16,32,48,64,80,96,112,128,144,160,176,192,208,224,240
    stp xzr, xzr, [sp, #\offset]
    .endr
    .irp reg, x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15
    mov \reg, xzr
    .endr
    add sp, sp, #256
    ret
