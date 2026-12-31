        // x1: working polynomial, x2: twiddles, w3: inverse.
        // Only x11..x14 load or derive secret data. No stack is used.
        mov w4, #0
.Lcopy:
        ldrh w11, [x0, x4, lsl #1]
        strh w11, [x1, x4, lsl #1]
        add w4, w4, #1
        cmp w4, #256
        b.lo .Lcopy

        mov w15, #3329
        movz w16, #0xafb7
        movk w16, #0x13, lsl #16
        .macro bounded reg
        subs \reg, \reg, w15
        csel w14, w15, wzr, lo
        add \reg, \reg, w14
        .endm
        // w11 is the product, w14 is the reciprocal-reduction scratch.
        .macro product
        umull x14, w11, w16
        lsr x14, x14, #32
        msub w11, w14, w15, w11
        bounded w11
        .endm

        mov w5, #128
        mov w6, #1
        cbz w3, .Llayer
        mov w5, #2
        mov w6, #127
.Llayer:
        mov w7, #0
.Lgroup:
        add w8, w7, w5
        mov w4, w7
        ldrh w9, [x2, x6, lsl #1]
        cbnz w3, .Linverse_group
        add w6, w6, #1
.Lforward:
        add w10, w4, w5
        ldrh w11, [x1, x10, lsl #1]
        mul w11, w11, w9
        product
        ldrh w12, [x1, x4, lsl #1]
        add w13, w12, w15
        sub w13, w13, w11
        bounded w13
        strh w13, [x1, x10, lsl #1]
        add w11, w11, w12
        bounded w11
        strh w11, [x1, x4, lsl #1]
        add w4, w4, #1
        cmp w4, w8
        b.lo .Lforward
        b .Lnext_group
.Linverse_group:
        sub w6, w6, #1
.Linverse:
        add w10, w4, w5
        ldrh w11, [x1, x10, lsl #1]
        ldrh w12, [x1, x4, lsl #1]
        add w13, w11, w12
        bounded w13
        strh w13, [x1, x4, lsl #1]
        add w11, w11, w15
        sub w11, w11, w12
        bounded w11
        mul w11, w11, w9
        product
        strh w11, [x1, x10, lsl #1]
        add w4, w4, #1
        cmp w4, w8
        b.lo .Linverse
.Lnext_group:
        add w7, w8, w5
        cmp w7, #256
        b.lo .Lgroup
        cbnz w3, .Linverse_layer
        lsr w5, w5, #1
        cmp w5, #2
        b.hs .Llayer
        b .Ldone
.Linverse_layer:
        lsl w5, w5, #1
        cmp w5, #128
        b.ls .Llayer
        mov w4, #0
        mov w9, #3303
.Lscale:
        ldrh w11, [x1, x4, lsl #1]
        mul w11, w11, w9
        product
        strh w11, [x1, x4, lsl #1]
        add w4, w4, #1
        cmp w4, #256
        b.lo .Lscale
.Ldone:
        mov x11, xzr
        mov x12, xzr
        mov x13, xzr
        mov x14, xzr
        cmp wzr, wzr
        ret
        .purgem product
        .purgem bounded
