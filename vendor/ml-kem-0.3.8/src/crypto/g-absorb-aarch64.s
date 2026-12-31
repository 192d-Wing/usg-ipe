    // x0: zeroed owner. x1: first 32 bytes. x2: tail. x3: public length.
    ldp x4, x5, [x1]
    stp x4, x5, [x0]
    ldp x4, x5, [x1, #16]
    stp x4, x5, [x0, #16]
    mov x6, #0x8000000000000000
    cmp x3, #32
    b.ne 2f
    ldp x4, x5, [x2]
    stp x4, x5, [x0, #32]
    ldp x4, x5, [x2, #16]
    stp x4, x5, [x0, #48]
    add x6, x6, #6
    b 3f
2:
    ldrb w4, [x2]
    orr w4, w4, #0x600
    str x4, [x0, #32]
3:
    str x6, [x0, #64]
    mov x4, xzr
    mov x5, xzr
    cmp wzr, wzr
    ret
