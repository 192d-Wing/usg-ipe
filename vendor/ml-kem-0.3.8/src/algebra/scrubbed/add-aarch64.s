    mov x3, #0
    mov w6, #3329
2:
    ldrh w4, [x0, x3, lsl #1]
    ldrh w5, [x1, x3, lsl #1]
    cbnz w2, 3f
    add w4, w4, w5
    subs w4, w4, w6
    b 4f
3:
    subs w4, w4, w5
4:
    csel w5, w6, wzr, lo
    add w4, w4, w5
    strh w4, [x0, x3, lsl #1]
    add x3, x3, #1
    cmp x3, #256
    b.lo 2b
    mov x4, xzr
    mov x5, xzr
    cmp wzr, wzr
    ret
