//! Erase volatile state at secret-processing boundaries on the supported Linux ABIs.

#[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
mod native {
    use core::arch::naked_asm;

    cpufeatures::new!(avx, "avx");
    cpufeatures::new!(avx512, "avx", "avx512f");

    pub(super) fn mode() -> u32 {
        if avx512::get() {
            2
        } else {
            u32::from(avx::get())
        }
    }

    // SysV AMD64 passes the public feature mode in EDI. This leaf touches
    // only call-clobbered machine state, with no frame or memory operands.
    #[unsafe(naked)]
    pub(super) unsafe extern "C" fn clear(_mode: u32) {
        naked_asm!(
            "test edi, edi",
            "jz 2f",
            "vzeroall",
            "cmp edi, 2",
            "jne 3f",
            "vpxord zmm16, zmm16, zmm16",
            "vpxord zmm17, zmm17, zmm17",
            "vpxord zmm18, zmm18, zmm18",
            "vpxord zmm19, zmm19, zmm19",
            "vpxord zmm20, zmm20, zmm20",
            "vpxord zmm21, zmm21, zmm21",
            "vpxord zmm22, zmm22, zmm22",
            "vpxord zmm23, zmm23, zmm23",
            "vpxord zmm24, zmm24, zmm24",
            "vpxord zmm25, zmm25, zmm25",
            "vpxord zmm26, zmm26, zmm26",
            "vpxord zmm27, zmm27, zmm27",
            "vpxord zmm28, zmm28, zmm28",
            "vpxord zmm29, zmm29, zmm29",
            "vpxord zmm30, zmm30, zmm30",
            "vpxord zmm31, zmm31, zmm31",
            "kxorw k0, k0, k0",
            "kxorw k1, k1, k1",
            "kxorw k2, k2, k2",
            "kxorw k3, k3, k3",
            "kxorw k4, k4, k4",
            "kxorw k5, k5, k5",
            "kxorw k6, k6, k6",
            "kxorw k7, k7, k7",
            "jmp 3f",
            "2:",
            "pxor xmm0, xmm0",
            "pxor xmm1, xmm1",
            "pxor xmm2, xmm2",
            "pxor xmm3, xmm3",
            "pxor xmm4, xmm4",
            "pxor xmm5, xmm5",
            "pxor xmm6, xmm6",
            "pxor xmm7, xmm7",
            "pxor xmm8, xmm8",
            "pxor xmm9, xmm9",
            "pxor xmm10, xmm10",
            "pxor xmm11, xmm11",
            "pxor xmm12, xmm12",
            "pxor xmm13, xmm13",
            "pxor xmm14, xmm14",
            "pxor xmm15, xmm15",
            "3:",
            "xor eax, eax",
            "xor ecx, ecx",
            "xor edx, edx",
            "xor esi, esi",
            "xor edi, edi",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "ret",
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64", not(miri)))]
mod native {
    use core::arch::naked_asm;

    pub(super) fn mode() -> u32 {
        0
    }

    // Preserve the AAPCS64 lower halves of v8-v15, x18 (platform), and
    // x19-x30/SP. This profile uses base A64 and Advanced SIMD.
    #[unsafe(naked)]
    pub(super) unsafe extern "C" fn clear(_mode: u32) {
        naked_asm!(
            "movi v0.16b, #0",
            "movi v1.16b, #0",
            "movi v2.16b, #0",
            "movi v3.16b, #0",
            "movi v4.16b, #0",
            "movi v5.16b, #0",
            "movi v6.16b, #0",
            "movi v7.16b, #0",
            "mov v8.d[1], xzr",
            "mov v9.d[1], xzr",
            "mov v10.d[1], xzr",
            "mov v11.d[1], xzr",
            "mov v12.d[1], xzr",
            "mov v13.d[1], xzr",
            "mov v14.d[1], xzr",
            "mov v15.d[1], xzr",
            "movi v16.16b, #0",
            "movi v17.16b, #0",
            "movi v18.16b, #0",
            "movi v19.16b, #0",
            "movi v20.16b, #0",
            "movi v21.16b, #0",
            "movi v22.16b, #0",
            "movi v23.16b, #0",
            "movi v24.16b, #0",
            "movi v25.16b, #0",
            "movi v26.16b, #0",
            "movi v27.16b, #0",
            "movi v28.16b, #0",
            "movi v29.16b, #0",
            "movi v30.16b, #0",
            "movi v31.16b, #0",
            "mov x0, xzr",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "mov x5, xzr",
            "mov x6, xzr",
            "mov x7, xzr",
            "mov x8, xzr",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "mov x13, xzr",
            "mov x14, xzr",
            "mov x15, xzr",
            "mov x16, xzr",
            "mov x17, xzr",
            "msr nzcv, xzr",
            "ret",
        );
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64"),
    not(miri)
)))]
mod native {
    pub(super) fn mode() -> u32 {
        0
    }

    pub(super) unsafe extern "C" fn clear(_: u32) {}
}

/// Clears volatile registers at drop on the supported Linux targets.
/// Declare it before any guarded state so it runs after the memory wipes.
#[doc(hidden)]
pub struct ExitRegisters(u32);

impl ExitRegisters {
    /// Resolve public CPU and OS capabilities before processing secrets.
    #[inline]
    pub fn new() -> Self {
        Self(native::mode())
    }
}

impl Default for ExitRegisters {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ExitRegisters {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: capabilities come from native::mode. The leaf preserves the
        // ABI-required state and does not access memory or the stack.
        unsafe { native::clear(self.0) };
    }
}
