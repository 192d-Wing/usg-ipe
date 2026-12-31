.text
.p2align 4
.globl ipe_field_arithmetic
.hidden ipe_field_arithmetic
.type ipe_field_arithmetic,%function
ipe_field_arithmetic:
    // x0=out, x1=a, x2=b, x3=modulus, x4=guarded scratch.
    cmp w5, #1
    b.eq .Lf_add
    b.hi .Lf_sub

    // The product and two 32-bit addends together fit in 64 bits.
    .macro accumulate source
    mov w7, #0
    mov x9, xzr
.Lf_mac\@:
    ldr x10, [\source, x7, lsl #3]
    ldr x11, [x4, x7, lsl #3]
    madd x10, x10, x8, x11
    add x10, x10, x9
    mov w11, w10
    str x11, [x4, x7, lsl #3]
    lsr x9, x10, #32
    add w7, w7, #1
    cmp w7, #12
    b.lo .Lf_mac\@
    ldp x10, x11, [x4, #96]
    add x10, x10, x9
    mov w12, w10
    lsr x10, x10, #32
    add x11, x11, x10
    stp x12, x11, [x4, #96]
    .endm

    // Coarsely integrated operand scanning Montgomery multiplication.
    mov w6, #0
.Lf_mul_outer:
    ldr x8, [x1, x6, lsl #3]
    accumulate x2
    ldr w8, [x4]
    ldr w10, [x3, #96]
    mul w8, w8, w10
    accumulate x3

    mov w7, #0
.Lf_shift:
    add x5, x4, x7, lsl #3
    ldr x10, [x5, #8]
    str x10, [x5]
    add w7, w7, #1
    cmp w7, #13
    b.lo .Lf_shift
    str xzr, [x4, #104]
    add w6, w6, #1
    cmp w6, #12
    b.lo .Lf_mul_outer
    b .Lf_reduce

.Lf_add:
    mov w7, #0
    mov x8, xzr
.Lf_add_loop:
    ldr x10, [x1, x7, lsl #3]
    ldr x11, [x2, x7, lsl #3]
    add x10, x10, x11
    add x10, x10, x8
    mov w11, w10
    str x11, [x4, x7, lsl #3]
    lsr x8, x10, #32
    add w7, w7, #1
    cmp w7, #12
    b.lo .Lf_add_loop
    str x8, [x4, #96]
    b .Lf_reduce

.Lf_sub:
    mov w7, #0
    mov x8, xzr
.Lf_sub_loop:
    ldr x10, [x1, x7, lsl #3]
    ldr x11, [x2, x7, lsl #3]
    sub x10, x10, x11
    sub x10, x10, x8
    mov w11, w10
    str x11, [x4, x7, lsl #3]
    lsr x8, x10, #63
    add w7, w7, #1
    cmp w7, #12
    b.lo .Lf_sub_loop
    neg x8, x8
    mov w7, #0
    mov x9, xzr
.Lf_correct_sub:
    ldr x10, [x3, x7, lsl #3]
    ldr x11, [x4, x7, lsl #3]
    and x10, x10, x8
    add x10, x10, x11
    add x10, x10, x9
    mov w11, w10
    str x11, [x0, x7, lsl #3]
    lsr x9, x10, #32
    add w7, w7, #1
    cmp w7, #12
    b.lo .Lf_correct_sub
    b .Lf_clear

.Lf_reduce:
    mov w7, #0
    mov x8, xzr
.Lf_trial:
    ldr x10, [x4, x7, lsl #3]
    ldr x11, [x3, x7, lsl #3]
    sub x10, x10, x11
    sub x10, x10, x8
    mov w11, w10
    str x11, [x0, x7, lsl #3]
    lsr x8, x10, #63
    add w7, w7, #1
    cmp w7, #12
    b.lo .Lf_trial
    ldr x10, [x4, #96]
    sub x10, x10, x8
    asr x10, x10, #63
    mov w7, #0
.Lf_pick:
    ldr x11, [x0, x7, lsl #3]
    ldr x12, [x4, x7, lsl #3]
    eor x12, x12, x11
    and x12, x12, x10
    eor x11, x11, x12
    str x11, [x0, x7, lsl #3]
    add w7, w7, #1
    cmp w7, #12
    b.lo .Lf_pick

.Lf_clear:
    mov w7, #0
.Lf_clear_loop:
    str xzr, [x4, x7, lsl #3]
    add w7, w7, #1
    cmp w7, #14
    b.lo .Lf_clear_loop
    mov x8, xzr
    mov x9, xzr
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    cmp wzr, wzr
    ret
    .purgem accumulate
.size ipe_field_arithmetic,.-ipe_field_arithmetic

.p2align 4
.globl ipe_field_select
.hidden ipe_field_select
.type ipe_field_select,%function
ipe_field_select:
    ldrb w5, [x2]
    lsr w5, w5, w3
    and w5, w5, #1
    neg x5, x5
    mov w6, #0
.Ls_loop:
    ldr x7, [x0, x6, lsl #3]
    ldr x8, [x1, x6, lsl #3]
    eor x9, x7, x8
    and x9, x9, x5
    eor x7, x7, x9
    str x7, [x0, x6, lsl #3]
    cbz w4, .Ls_next
    eor x8, x8, x9
    str x8, [x1, x6, lsl #3]
.Ls_next:
    add w6, w6, #1
    cmp w6, #12
    b.lo .Ls_loop
    mov x5, xzr
    mov x7, xzr
    mov x8, xzr
    mov x9, xzr
    cmp wzr, wzr
    ret
.size ipe_field_select,.-ipe_field_select

.p2align 4
.globl ipe_field_export
.hidden ipe_field_export
.type ipe_field_export,%function
ipe_field_export:
    mov w4, #0
    cbz w3, .Le_little
    add x0, x0, x2, lsl #2
.Le_big:
    ldr x5, [x1, x4, lsl #3]
    rev w5, w5
    str w5, [x0, #-4]!
    add w4, w4, #1
    cmp x4, x2
    b.lo .Le_big
    b .Le_done
.Le_little:
    ldr x5, [x1, x4, lsl #3]
    str w5, [x0, x4, lsl #2]
    add w4, w4, #1
    cmp x4, x2
    b.lo .Le_little
.Le_done:
    mov x5, xzr
    cmp wzr, wzr
    ret
.size ipe_field_export,.-ipe_field_export

.p2align 4
.globl ipe_p384_scalar_is_valid
.hidden ipe_p384_scalar_is_valid
.type ipe_p384_scalar_is_valid,%function
ipe_p384_scalar_is_valid:
    mov w2, #48
    mov w3, #0
    mov w4, #0
.Lv_loop:
    sub w2, w2, #1
    ldrb w5, [x0, x2]
    ldrb w6, [x1, x2]
    orr w4, w4, w5
    sub w5, w5, w6
    sub w5, w5, w3
    lsr w3, w5, #31
    cbnz w2, .Lv_loop
    cmp w4, #0
    cset w0, ne
    and w0, w0, w3
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    cmp wzr, wzr
    ret
.size ipe_p384_scalar_is_valid,.-ipe_p384_scalar_is_valid
