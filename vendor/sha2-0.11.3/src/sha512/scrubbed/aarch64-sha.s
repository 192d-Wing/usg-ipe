// AAPCS64. x0 = state, x1 = block, x2 = round constants.
// All working vectors are volatile. No stack writes.
    .arch_extension sha3
    ldp q0, q1, [x0]
    ldp q2, q3, [x0, #32]
    mov v16.16b, v0.16b
    mov v17.16b, v1.16b
    mov v18.16b, v2.16b
    mov v19.16b, v3.16b
    ldp q4, q5, [x1]
    ldp q6, q7, [x1, #32]
    ldp q20, q21, [x1, #64]
    ldp q22, q23, [x1, #96]
    .irp reg, 4,5,6,7,20,21,22,23
    rev64 v\reg\().16b, v\reg\().16b
    .endr

    // SHA512H/H2 process two rounds. Pair names rotate every invocation.
    .macro usg_sha512_round idx, word, a, b, c, d
    ldr q24, [x2, #\idx]
    add v24.2d, v24.2d, v\word\().2d
    ext v24.16b, v24.16b, v24.16b, #8
    add v24.2d, v24.2d, v\d\().2d
    ext v25.16b, v\c\().16b, v\d\().16b, #8
    ext v26.16b, v\b\().16b, v\c\().16b, #8
    sha512h q24, q25, v26.2d
    mov v\d\().16b, v24.16b
    sha512h2 q\d, q\b, v\a\().2d
    add v\b\().2d, v\b\().2d, v24.2d
    .endm

    .macro usg_sha512_schedule idx, w, next, prior, left, right, a, b, c, d
    sha512su0 v\w\().2d, v\next\().2d
    ext v27.16b, v\left\().16b, v\right\().16b, #8
    sha512su1 v\w\().2d, v\prior\().2d, v27.2d
    usg_sha512_round \idx, \w, \a, \b, \c, \d
    .endm

    usg_sha512_round 0,   4, 0, 1, 2, 3
    usg_sha512_round 16,  5, 3, 0, 1, 2
    usg_sha512_round 32,  6, 2, 3, 0, 1
    usg_sha512_round 48,  7, 1, 2, 3, 0
    usg_sha512_round 64, 20, 0, 1, 2, 3
    usg_sha512_round 80, 21, 3, 0, 1, 2
    usg_sha512_round 96, 22, 2, 3, 0, 1
    usg_sha512_round 112,23, 1, 2, 3, 0

    .irp group, 128,256,384,512
    usg_sha512_schedule \group,      4,  5, 23, 20, 21, 0, 1, 2, 3
    usg_sha512_schedule \group+16,   5,  6,  4, 21, 22, 3, 0, 1, 2
    usg_sha512_schedule \group+32,   6,  7,  5, 22, 23, 2, 3, 0, 1
    usg_sha512_schedule \group+48,   7, 20,  6, 23,  4, 1, 2, 3, 0
    usg_sha512_schedule \group+64,  20, 21,  7,  4,  5, 0, 1, 2, 3
    usg_sha512_schedule \group+80,  21, 22, 20,  5,  6, 3, 0, 1, 2
    usg_sha512_schedule \group+96,  22, 23, 21,  6,  7, 2, 3, 0, 1
    usg_sha512_schedule \group+112, 23,  4, 22,  7, 20, 1, 2, 3, 0
    .endr
    .purgem usg_sha512_round
    .purgem usg_sha512_schedule

    add v0.2d, v0.2d, v16.2d
    add v1.2d, v1.2d, v17.2d
    add v2.2d, v2.2d, v18.2d
    add v3.2d, v3.2d, v19.2d
    stp q0, q1, [x0]
    stp q2, q3, [x0, #32]
    .irp reg, 0,1,2,3,4,5,6,7,16,17,18,19,20,21,22,23,24,25,26,27
    eor v\reg\().16b, v\reg\().16b, v\reg\().16b
    .endr
    ret
