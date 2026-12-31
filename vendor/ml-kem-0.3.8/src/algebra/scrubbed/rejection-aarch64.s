    // Compare every byte and keep the equality mask inside the leaf.
    mov x5, #0
    mov w6, #0
    cbz x4, 3f
2:
    ldrb w7, [x2, x5]
    ldrb w8, [x3, x5]
    eor w7, w7, w8
    orr w6, w6, w7
    add x5, x5, #1
    cmp x5, x4
    b.lo 2b
3:
    cmp w6, #0
    csetm w6, eq
    mov x5, #0
4:
    ldrb w7, [x1, x5]
    ldrb w8, [x0, x5]
    eor w7, w7, w8
    and w7, w7, w6
    eor w7, w7, w8
    strb w7, [x0, x5]
    add x5, x5, #1
    cmp x5, #32
    b.lo 4b
    mov x6, xzr
    mov x7, xzr
    mov x8, xzr
    cmp wzr, wzr
    ret
