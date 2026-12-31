    mov w9, #1
    lsl w9, w9, w2
    sub w9, w9, #1
    movz w10, #0xbedd
    movk w10, #0x4e, lsl #16
    mov x3, #0
    mov w4, #0
    mov w5, #0
2:
    ldrh w6, [x0, x3, lsl #1]
    lsl w6, w6, w2
    add w6, w6, #1665
    umull x6, w6, w10
    lsr x6, x6, #34
    and w6, w6, w9
    lsl w6, w6, w4
    orr w5, w5, w6
    add w4, w4, w2
3:
    cmp w4, #8
    b.lo 4f
    strb w5, [x1], #1
    lsr w5, w5, #8
    sub w4, w4, #8
    b 3b
4:
    add x3, x3, #1
    cmp x3, #256
    b.lo 2b
    mov x5, xzr
    mov x6, xzr
    cmp wzr, wzr
    ret
