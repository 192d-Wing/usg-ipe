    // x0=a, x1=b, x2=output, x3=public gamma.
    movz w11, #0xafb7
    movk w11, #0x13, lsl #16
    mov w12, #3329
    .macro base_reduce
    umull x8, w7, w11
    lsr x8, x8, #32
    msub w7, w8, w12, w7
    subs w7, w7, w12
    csel w8, w12, wzr, lo
    add w7, w7, w8
    .endm
    mov x4, #0
2:
    ldrh w9, [x0, x4]
    ldrh w10, [x1, x4]
    add x5, x4, #2
    ldrh w7, [x1, x5]
    mul w7, w7, w9
    ldrh w8, [x0, x5]
    madd w7, w8, w10, w7
    ldrh w8, [x2, x5]
    add w7, w7, w8
    base_reduce
    strh w7, [x2, x5]

    ldrh w7, [x0, x5]
    ldrh w8, [x1, x5]
    mul w7, w7, w8
    base_reduce
    lsr x6, x4, #1
    ldrh w8, [x3, x6]
    mul w7, w7, w8
    madd w7, w9, w10, w7
    ldrh w8, [x2, x4]
    add w7, w7, w8
    base_reduce
    strh w7, [x2, x4]
    add x4, x4, #4
    cmp x4, #512
    b.lo 2b
    mov x7, xzr
    mov x8, xzr
    mov x9, xzr
    mov x10, xzr
    cmp wzr, wzr
    ret
    .purgem base_reduce
