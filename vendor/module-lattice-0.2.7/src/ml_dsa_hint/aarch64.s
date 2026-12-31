// AAPCS64: x0/x1 coefficients, x2 hint, x3 weight, x4 norm flag.
    ldr w5, [x0]
    ldr w6, [x1]
    movz w8, #{modulus_lo}
    movk w8, #{modulus_hi}, lsl #16
    movz w9, #{gamma2_lo}
    movk w9, #{gamma2_hi}, lsl #16
    sub w7, w8, w6
    cmp w6, w7
    csel w7, w6, w7, lo
    cmp w7, w9
    cset w7, lo
    ldrb w10, [x4]
    and w7, w7, w10
    strb w7, [x4]

    add w6, w6, w5
    subs w10, w6, w8
    csel w6, w10, w6, hs
    sub w9, w9, #1

    // See the x86-64 leaf for the bounded division identity.
    .irp word, w5,w6
    add \word, \word, w9
    lsr \word, \word, #9
    add \word, \word, \word, lsr #10
    add \word, \word, #1
    lsr \word, \word, #10
    .endr

    eor w5, w5, w6
    tst w5, #15
    cset w5, ne
    strb w5, [x2]
    ldr x6, [x3]
    add x6, x6, x5
    str x6, [x3]

    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    mov x10, xzr
    cmp wzr, wzr
    ret
