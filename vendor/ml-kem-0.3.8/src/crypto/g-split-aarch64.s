    ldp x3, x4, [x0]
    stp x3, x4, [x1]
    ldp x3, x4, [x0, #16]
    stp x3, x4, [x1, #16]
    ldp x3, x4, [x0, #32]
    stp x3, x4, [x2]
    ldp x3, x4, [x0, #48]
    stp x3, x4, [x2, #16]
    mov x3, xzr
    mov x4, xzr
    cmp wzr, wzr
    ret
