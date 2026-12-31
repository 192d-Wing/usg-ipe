.text
.p2align 4
.globl polyval_portable_block
.hidden polyval_portable_block
.type polyval_portable_block,%function
polyval_portable_block:
    .cfi_startproc
    ldp x3, x4, [x0]
    ldp x5, x6, [x1]
    eor x3, x3, x5
    eor x4, x4, x6
    ldp x5, x6, [x2]
    mov x7, xzr
    mov x8, xzr
    mov x9, #128
    mov x12, #0xe100000000000000
.Lpolyval_round:
    and x10, x3, #1
    neg x10, x10
    and x11, x10, x5
    eor x7, x7, x11
    and x11, x10, x6
    eor x8, x8, x11
    extr x3, x4, x3, #1
    lsr x4, x4, #1
    and x10, x7, #1
    neg x10, x10
    and x10, x10, x12
    extr x7, x8, x7, #1
    eor x8, x10, x8, lsr #1
    subs x9, x9, #1
    b.ne .Lpolyval_round
    stp x7, x8, [x0]
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    mov x8, xzr
    mov x10, xzr
    mov x11, xzr
.globl polyval_portable_return
.hidden polyval_portable_return
polyval_portable_return:
    ret
    .cfi_endproc
.size polyval_portable_block, .-polyval_portable_block
