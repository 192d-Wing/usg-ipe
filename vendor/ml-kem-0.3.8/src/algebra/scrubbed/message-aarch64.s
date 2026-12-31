    mov x2, #0
    mov w7, #1665
    mov w8, #3329
2:
    lsr x3, x2, #3
    and w4, w2, #7
    ldrb w5, [x1, x3]
    lsr w5, w5, w4
    and w5, w5, #1
    ldrh w6, [x0, x2, lsl #1]
    madd w5, w5, w7, w6
    subs w5, w5, w8
    csel w6, w8, wzr, lo
    add w5, w5, w6
    strh w5, [x0, x2, lsl #1]
    add x2, x2, #1
    cmp x2, #256
    b.lo 2b
    mov x5, xzr
    mov x6, xzr
    cmp wzr, wzr
    ret
