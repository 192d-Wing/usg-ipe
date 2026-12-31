// AAPCS64. x0 = state, x1 = block, x2 = constants.
// No stack frame. All vectors are caller-saved, including v16 and v17.
    .arch_extension sha2
    ldp q0, q1, [x0]
    mov v6.16b, v0.16b
    mov v7.16b, v1.16b
    ldp q2, q3, [x1]
    ldp q4, q5, [x1, #32]
    .irp reg, 2,3,4,5
    rev32 v\reg\().16b, v\reg\().16b
    .endr

    .macro usg_sha256_round_arm idx, word
    ldr q16, [x2, #\idx]
    add v16.4s, v16.4s, \word\().4s
    mov v17.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q17, v16.4s
    .endm

    .macro usg_sha256_schedule_arm idx, w0, w1, w2, w3
    sha256su0 \w0\().4s, \w1\().4s
    sha256su1 \w0\().4s, \w2\().4s, \w3\().4s
    usg_sha256_round_arm \idx, \w0
    .endm

    usg_sha256_round_arm 0, v2
    usg_sha256_round_arm 16, v3
    usg_sha256_round_arm 32, v4
    usg_sha256_round_arm 48, v5

    .irp group, 64,128,192
    usg_sha256_schedule_arm \group, v2, v3, v4, v5
    usg_sha256_schedule_arm \group+16, v3, v4, v5, v2
    usg_sha256_schedule_arm \group+32, v4, v5, v2, v3
    usg_sha256_schedule_arm \group+48, v5, v2, v3, v4
    .endr
    .purgem usg_sha256_schedule_arm
    .purgem usg_sha256_round_arm

    add v0.4s, v0.4s, v6.4s
    add v1.4s, v1.4s, v7.4s
    stp q0, q1, [x0]
    .irp reg, 0,1,2,3,4,5,6,7,16,17
    eor v\reg\().16b, v\reg\().16b, v\reg\().16b
    .endr
    ret
