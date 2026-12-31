// AAPCS64
// x0 state, x1 round constants, x2 count, x3 cycle table, w4 mode
// 40 bytes of secret scratch in a 16-byte-aligned 48-byte frame.
    .arch_extension sha3
    sub sp, sp, #48
    cbz x2, 9f
1:
    // Theta: compute all five column parities before changing any lane.
    mov x5, #0
2:
    add x6, x0, x5
    ldr x7, [x6]
    ldr x8, [x6, #40]
    eor x7, x7, x8
    ldr x8, [x6, #80]
    eor x7, x7, x8
    ldr x8, [x6, #120]
    eor x7, x7, x8
    ldr x8, [x6, #160]
    eor x7, x7, x8
    str x7, [sp, x5]
    add x5, x5, #8
    cmp x5, #40
    b.ne 2b

    mov x5, #0
    mov x9, #32
    mov x10, #8
3:
    ldr x7, [sp, x9]
    ldr x8, [sp, x10]
    eor x7, x7, x8, ror #63
    add x6, x0, x5
    .irp offset, 0,40,80,120,160
    ldr x8, [x6, #\offset]
    eor x8, x8, x7
    str x8, [x6, #\offset]
    .endr
    mov x9, x5
    add x5, x5, #8
    add x10, x10, #8
    cmp x10, #40
    csel x10, x10, xzr, lo
    cmp x5, #40
    b.ne 3b

    // Rho and pi: follow the 24-lane cycle, keeping one displaced value.
    ldr x7, [x0, #8]
    mov x5, #0
5:
    ldrh w9, [x3, x5, lsl #1]
    and x6, x9, #255
    lsr w9, w9, #8
    neg w9, w9
    ror x7, x7, x9
    ldr x8, [x0, x6]
    str x7, [x0, x6]
    mov x7, x8
    add x5, x5, #1
    cmp x5, #24
    b.ne 5b

    // Chi: preserve one original row, then update its five lanes.
    mov x5, #0
6:
    add x6, x0, x5
    ldp x7, x8, [x6]
    stp x7, x8, [sp]
    ldp x7, x8, [x6, #16]
    stp x7, x8, [sp, #16]
    ldr x7, [x6, #32]
    str x7, [sp, #32]

    .macro usg_keccak_chi_arm current, next, after
    ldr x7, [sp, #\current]
    ldr x8, [sp, #\next]
    ldr x11, [sp, #\after]
    cbnz w4, .Lkeccak_arm_sha3\@
    bic x8, x11, x8
    eor x7, x7, x8
    b .Lkeccak_arm_write\@
.Lkeccak_arm_sha3\@:
    fmov d0, x7
    fmov d1, x11
    fmov d2, x8
    bcax v0.16b, v0.16b, v1.16b, v2.16b
    fmov x7, d0
.Lkeccak_arm_write\@:
    str x7, [x6, #\current]
    .endm

    usg_keccak_chi_arm 0, 8, 16
    usg_keccak_chi_arm 8, 16, 24
    usg_keccak_chi_arm 16, 24, 32
    usg_keccak_chi_arm 24, 32, 0
    usg_keccak_chi_arm 32, 0, 8
    .purgem usg_keccak_chi_arm

    add x5, x5, #40
    cmp x5, #200
    b.ne 6b

    // Iota.
    ldr x7, [x0]
    ldr x8, [x1], #8
    eor x7, x7, x8
    str x7, [x0]
    subs x2, x2, #1
    b.ne 1b
9:
    cbz w4, 8f
    eor v0.16b, v0.16b, v0.16b
    eor v1.16b, v1.16b, v1.16b
    eor v2.16b, v2.16b, v2.16b
8:
    stp xzr, xzr, [sp]
    stp xzr, xzr, [sp, #16]
    str xzr, [sp, #32]
    mov x7, xzr
    mov x8, xzr
    mov x11, xzr
    add sp, sp, #48
    ret
