use core::arch::asm;

cpufeatures::new!(avx, "avx");
cpufeatures::new!(avx512, "avx", "avx512f");

/// Keep the output bytes out of compiler-managed registers and spill slots.
#[inline(always)]
#[allow(
    unsafe_code,
    reason = "bounded copy between nonoverlapping Rust slices"
)]
pub(super) fn copy_output(output: &mut [u8], input: &[u8]) {
    assert_eq!(output.len(), input.len());
    // SAFETY: The two borrows cover distinct regions of equal length. SysV and
    // Rust asm enter with DF clear. The final cursor values are discarded.
    unsafe {
        asm!(
            "rep movsb",
            inout("rdi") output.as_mut_ptr() => _,
            inout("rsi") input.as_ptr() => _,
            inout("rcx") input.len() => _,
            options(nostack, preserves_flags),
        );
    }
}

pub(super) struct ExitRegisters(u32);

impl ExitRegisters {
    #[inline]
    pub(super) fn new() -> Self {
        // These checks include OS support for saving the relevant vector state.
        Self(if avx512::get() {
            2
        } else if avx::get() {
            1
        } else {
            0
        })
    }
}

impl Drop for ExitRegisters {
    #[inline(always)]
    #[allow(
        unsafe_code,
        reason = "clears caller-saved registers after digest finalization"
    )]
    fn drop(&mut self) {
        // SAFETY: The public mode comes from CPU and OS feature detection.
        // Only SysV caller-saved registers and flags are modified, with no
        // access to memory or the stack. Leave the compiler memory barrier
        // in place so this cleanup stays after the scratch-buffer wipe.
        unsafe {
            asm!(
                "test eax, eax",
                "jz 2f",
                "vzeroall",
                "cmp eax, 2",
                "jne 3f",
                "vpxord zmm16, zmm16, zmm16", "vpxord zmm17, zmm17, zmm17",
                "vpxord zmm18, zmm18, zmm18", "vpxord zmm19, zmm19, zmm19",
                "vpxord zmm20, zmm20, zmm20", "vpxord zmm21, zmm21, zmm21",
                "vpxord zmm22, zmm22, zmm22", "vpxord zmm23, zmm23, zmm23",
                "vpxord zmm24, zmm24, zmm24", "vpxord zmm25, zmm25, zmm25",
                "vpxord zmm26, zmm26, zmm26", "vpxord zmm27, zmm27, zmm27",
                "vpxord zmm28, zmm28, zmm28", "vpxord zmm29, zmm29, zmm29",
                "vpxord zmm30, zmm30, zmm30", "vpxord zmm31, zmm31, zmm31",
                "kxorw k0, k0, k0", "kxorw k1, k1, k1", "kxorw k2, k2, k2", "kxorw k3, k3, k3",
                "kxorw k4, k4, k4", "kxorw k5, k5, k5", "kxorw k6, k6, k6", "kxorw k7, k7, k7",
                "jmp 3f",
                "2:",
                "pxor xmm0, xmm0", "pxor xmm1, xmm1", "pxor xmm2, xmm2", "pxor xmm3, xmm3",
                "pxor xmm4, xmm4", "pxor xmm5, xmm5", "pxor xmm6, xmm6", "pxor xmm7, xmm7",
                "pxor xmm8, xmm8", "pxor xmm9, xmm9", "pxor xmm10, xmm10", "pxor xmm11, xmm11",
                "pxor xmm12, xmm12", "pxor xmm13, xmm13", "pxor xmm14, xmm14", "pxor xmm15, xmm15",
                "3:",
                "xor eax, eax", "xor ecx, ecx", "xor edx, edx",
                "xor esi, esi", "xor edi, edi",
                "xor r8d, r8d", "xor r9d, r9d", "xor r10d, r10d", "xor r11d, r11d",
                inlateout("eax") self.0 => _,
                clobber_abi("sysv64"),
                options(nostack),
            );
        }
    }
}
