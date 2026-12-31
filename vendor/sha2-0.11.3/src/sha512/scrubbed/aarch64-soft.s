// AAPCS64. x0 = state, x1 = block, x2 = constants.
// Stack holds W[0..80]. Working state a..h stays in x4..x11.
    sub sp, sp, #640
    mov x3, #0
1:
    ldr x4, [x1, x3, lsl #3]
    rev x4, x4
    str x4, [sp, x3, lsl #3]
    add x3, x3, #1
    cmp x3, #16
    b.ne 1b

    add x1, sp, #128
    mov x3, #64
2:
    ldur x4, [x1, #-120]
    ror x5, x4, #1
    eor x5, x5, x4, ror #8
    eor x5, x5, x4, lsr #7

    ldur x4, [x1, #-16]
    ror x6, x4, #19
    eor x6, x6, x4, ror #61
    eor x6, x6, x4, lsr #6
    ldur x7, [x1, #-56]
    ldur x8, [x1, #-128]
    add x5, x5, x6
    add x5, x5, x7
    add x5, x5, x8
    str x5, [x1], #8
    subs x3, x3, #1
    b.ne 2b

    ldp x4, x5, [x0]
    ldp x6, x7, [x0, #16]
    ldp x8, x9, [x0, #32]
    ldp x10, x11, [x0, #48]
    mov x3, #0
3:
    // T1 = h + Sigma1(e) + Ch(e, f, g) + K[t] + W[t].
    ror x12, x8, #14
    eor x12, x12, x8, ror #18
    eor x12, x12, x8, ror #41
    eor x13, x9, x10
    and x13, x13, x8
    eor x13, x13, x10
    ldr x14, [sp, x3, lsl #3]
    ldr x15, [x2, x3, lsl #3]
    add x12, x12, x13
    add x12, x12, x11
    add x12, x12, x14
    add x12, x12, x15

    // T2 = Sigma0(a) + Maj(a, b, c).
    ror x13, x4, #28
    eor x13, x13, x4, ror #34
    eor x13, x13, x4, ror #39
    eor x14, x4, x5
    and x14, x14, x6
    and x15, x4, x5
    eor x14, x14, x15
    add x13, x13, x14

    mov x11, x10
    mov x10, x9
    mov x9, x8
    add x8, x7, x12
    mov x7, x6
    mov x6, x5
    mov x5, x4
    add x4, x12, x13
    add x3, x3, #1
    cmp x3, #80
    b.ne 3b

    .macro usg_sha256_add_arm offset, first, second
    ldp x12, x13, [x0, #\offset]
    add x12, x12, \first
    add x13, x13, \second
    stp x12, x13, [x0, #\offset]
    .endm
    usg_sha256_add_arm 0, x4, x5
    usg_sha256_add_arm 16, x6, x7
    usg_sha256_add_arm 32, x8, x9
    usg_sha256_add_arm 48, x10, x11
    .purgem usg_sha256_add_arm

    mov x1, sp
    mov x3, #40
4:
    stp xzr, xzr, [x1], #16
    subs x3, x3, #1
    b.ne 4b
    .irp reg, x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15
    mov \reg, xzr
    .endr
    add sp, sp, #640
    ret
