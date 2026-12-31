        // rsi: working polynomial, rbx: twiddles, r12d: inverse.
        // Length, group start, group end, coefficient and right index are public.
        push rbx
        push r12
        push r13
        push r14
        push r15
        mov rbx, rdx
        mov r12d, ecx
        xor r11d, r11d
.Lcopy:
        movzx eax, word ptr [rdi + 2*r11]
        mov word ptr [rsi + 2*r11], ax
        inc r11d
        cmp r11d, 256
        jb .Lcopy

        // Reduce [0, 2q) with a mask. edx is secret scratch.
        .macro bounded reg
        sub \reg, 3329
        mov edx, \reg
        sar edx, 31
        and edx, 3329
        add \reg, edx
        .endm
        // The product is at most (q-1)^2. The reciprocal estimate
        // floor(x * floor(2^32/q) / 2^32) is at most one below floor(x/q).
        .macro product
        imul rdx, rax, 1290167
        shr rdx, 32
        imul edx, edx, 3329
        sub eax, edx
        bounded eax
        .endm

        mov r8d, 128
        mov r14d, 1
        test r12d, r12d
        jz .Llayer
        mov r8d, 2
        mov r14d, 127
.Llayer:
        xor r9d, r9d
.Lgroup:
        lea r10d, [r9 + r8]
        mov r11d, r9d
        movzx r13d, word ptr [rbx + 2*r14]
        test r12d, r12d
        jnz .Linverse_group
        inc r14d
.Lforward:
        lea r15d, [r11 + r8]
        movzx eax, word ptr [rsi + 2*r15]
        imul eax, r13d
        product
        movzx edi, word ptr [rsi + 2*r11]
        lea ecx, [rdi + 3329]
        sub ecx, eax
        bounded ecx
        mov word ptr [rsi + 2*r15], cx
        add eax, edi
        bounded eax
        mov word ptr [rsi + 2*r11], ax
        inc r11d
        cmp r11d, r10d
        jb .Lforward
        jmp .Lnext_group

.Linverse_group:
        dec r14d
.Linverse:
        lea r15d, [r11 + r8]
        movzx eax, word ptr [rsi + 2*r15]
        movzx edi, word ptr [rsi + 2*r11]
        lea ecx, [rax + rdi]
        bounded ecx
        mov word ptr [rsi + 2*r11], cx
        add eax, 3329
        sub eax, edi
        bounded eax
        imul eax, r13d
        product
        mov word ptr [rsi + 2*r15], ax
        inc r11d
        cmp r11d, r10d
        jb .Linverse

.Lnext_group:
        lea r9d, [r10 + r8]
        cmp r9d, 256
        jb .Lgroup
        test r12d, r12d
        jnz .Linverse_layer
        shr r8d, 1
        cmp r8d, 2
        jae .Llayer
        jmp .Ldone
.Linverse_layer:
        shl r8d, 1
        cmp r8d, 128
        jbe .Llayer
        xor r11d, r11d
.Lscale:
        movzx eax, word ptr [rsi + 2*r11]
        imul eax, eax, 3303
        product
        mov word ptr [rsi + 2*r11], ax
        inc r11d
        cmp r11d, 256
        jb .Lscale
.Ldone:
        xor eax, eax
        xor ecx, ecx
        xor edx, edx
        xor edi, edi
        cmp eax, eax
        pop r15
        pop r14
        pop r13
        pop r12
        pop rbx
        // The five ABI saves are within the SysV red zone after restoration.
        mov qword ptr [rsp - 40], 0
        mov qword ptr [rsp - 32], 0
        mov qword ptr [rsp - 24], 0
        mov qword ptr [rsp - 16], 0
        mov qword ptr [rsp - 8], 0
        ret
        .purgem product
        .purgem bounded
