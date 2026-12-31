.text
.p2align 4
.globl ipe_field_arithmetic
.hidden ipe_field_arithmetic
.type ipe_field_arithmetic,@function
ipe_field_arithmetic:
    // rdi=out, rsi=a, r10=b, r11=modulus, r12=guarded scratch.
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r10, rdx
    mov r11, rcx
    mov r12, r8
    cmp r9d, 1
    je .Lf_add
    ja .Lf_sub

    // The product and two 32-bit addends together fit in 64 bits.
    .macro accumulate source
    xor r14d, r14d
    xor r15d, r15d
.Lf_mac\@:
    mov rax, [\source + 8*r14]
    imul rax, rbx
    add rax, [r12 + 8*r14]
    add rax, r15
    mov edx, eax
    mov [r12 + 8*r14], rdx
    shr rax, 32
    mov r15, rax
    inc r14d
    cmp r14d, 12
    jb .Lf_mac\@
    mov rax, [r12 + 96]
    add rax, r15
    mov edx, eax
    mov [r12 + 96], rdx
    shr rax, 32
    add [r12 + 104], rax
    .endm

    // Coarsely integrated operand scanning Montgomery multiplication.
    xor r13d, r13d
.Lf_mul_outer:
    mov rbx, [rsi + 8*r13]
    accumulate r10
    mov rbx, [r12]
    imul ebx, dword ptr [r11 + 96]
    accumulate r11

    xor r14d, r14d
.Lf_shift:
    mov rax, [r12 + 8*r14 + 8]
    mov [r12 + 8*r14], rax
    inc r14d
    cmp r14d, 13
    jb .Lf_shift
    mov qword ptr [r12 + 104], 0
    inc r13d
    cmp r13d, 12
    jb .Lf_mul_outer
    jmp .Lf_reduce

.Lf_add:
    xor r14d, r14d
    xor ebx, ebx
.Lf_add_loop:
    mov rax, [rsi + 8*r14]
    add rax, [r10 + 8*r14]
    add rax, rbx
    mov edx, eax
    mov [r12 + 8*r14], rdx
    mov rbx, rax
    shr rbx, 32
    inc r14d
    cmp r14d, 12
    jb .Lf_add_loop
    mov [r12 + 96], rbx
    jmp .Lf_reduce

.Lf_sub:
    xor r14d, r14d
    xor ebx, ebx
.Lf_sub_loop:
    mov rax, [rsi + 8*r14]
    sub rax, [r10 + 8*r14]
    sub rax, rbx
    mov edx, eax
    mov [r12 + 8*r14], rdx
    mov rbx, rax
    shr rbx, 63
    inc r14d
    cmp r14d, 12
    jb .Lf_sub_loop
    neg rbx
    xor r14d, r14d
    xor r15d, r15d
.Lf_correct_sub:
    mov rax, [r11 + 8*r14]
    and rax, rbx
    add rax, [r12 + 8*r14]
    add rax, r15
    mov edx, eax
    mov [rdi + 8*r14], rdx
    shr rax, 32
    mov r15, rax
    inc r14d
    cmp r14d, 12
    jb .Lf_correct_sub
    jmp .Lf_clear

.Lf_reduce:
    xor r14d, r14d
    xor ebx, ebx
.Lf_trial:
    mov rax, [r12 + 8*r14]
    sub rax, [r11 + 8*r14]
    sub rax, rbx
    mov edx, eax
    mov [rdi + 8*r14], rdx
    mov rbx, rax
    shr rbx, 63
    inc r14d
    cmp r14d, 12
    jb .Lf_trial
    mov rax, [r12 + 96]
    sub rax, rbx
    sar rax, 63
    xor r14d, r14d
.Lf_pick:
    mov rdx, [rdi + 8*r14]
    mov rbx, [r12 + 8*r14]
    xor rbx, rdx
    and rbx, rax
    xor rdx, rbx
    mov [rdi + 8*r14], rdx
    inc r14d
    cmp r14d, 12
    jb .Lf_pick

.Lf_clear:
    xor r14d, r14d
.Lf_clear_loop:
    mov qword ptr [r12 + 8*r14], 0
    inc r14d
    cmp r14d, 14
    jb .Lf_clear_loop
    xor eax, eax
    xor edx, edx
    cmp eax, eax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    mov qword ptr [rsp - 8], 0
    mov qword ptr [rsp - 16], 0
    mov qword ptr [rsp - 24], 0
    mov qword ptr [rsp - 32], 0
    mov qword ptr [rsp - 40], 0
    ret
    .purgem accumulate
.size ipe_field_arithmetic,.-ipe_field_arithmetic

.p2align 4
.globl ipe_field_select
.hidden ipe_field_select
.type ipe_field_select,@function
ipe_field_select:
    movzx eax, byte ptr [rdx]
    shr eax, cl
    and eax, 1
    neg rax
    xor r9d, r9d
.Ls_loop:
    mov r10, [rdi + 8*r9]
    mov r11, [rsi + 8*r9]
    mov rdx, r10
    xor rdx, r11
    and rdx, rax
    xor r10, rdx
    mov [rdi + 8*r9], r10
    test r8d, r8d
    jz .Ls_next
    xor r11, rdx
    mov [rsi + 8*r9], r11
.Ls_next:
    inc r9d
    cmp r9d, 12
    jb .Ls_loop
    xor eax, eax
    xor edx, edx
    xor r10d, r10d
    xor r11d, r11d
    cmp eax, eax
    ret
.size ipe_field_select,.-ipe_field_select

.p2align 4
.globl ipe_field_export
.hidden ipe_field_export
.type ipe_field_export,@function
ipe_field_export:
    xor r8d, r8d
    test ecx, ecx
    jz .Le_little
    lea rdi, [rdi + 4*rdx - 4]
.Le_big:
    mov eax, [rsi + 8*r8]
    bswap eax
    mov [rdi], eax
    sub rdi, 4
    inc r8d
    cmp r8, rdx
    jb .Le_big
    jmp .Le_done
.Le_little:
    mov eax, [rsi + 8*r8]
    mov [rdi + 4*r8], eax
    inc r8d
    cmp r8, rdx
    jb .Le_little
.Le_done:
    xor eax, eax
    cmp eax, eax
    ret
.size ipe_field_export,.-ipe_field_export

.p2align 4
.globl ipe_p384_scalar_is_valid
.hidden ipe_p384_scalar_is_valid
.type ipe_p384_scalar_is_valid,@function
ipe_p384_scalar_is_valid:
    mov ecx, 48
    xor r8d, r8d
    xor r9d, r9d
.Lv_loop:
    dec ecx
    movzx eax, byte ptr [rdi + rcx]
    or r9d, eax
    movzx edx, byte ptr [rsi + rcx]
    sub eax, edx
    sub eax, r8d
    mov r8d, eax
    shr r8d, 31
    test ecx, ecx
    jnz .Lv_loop
    xor eax, eax
    test r9d, r9d
    setne al
    and eax, r8d
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    cmp edx, edx
    ret
.size ipe_p384_scalar_is_valid,.-ipe_p384_scalar_is_valid
