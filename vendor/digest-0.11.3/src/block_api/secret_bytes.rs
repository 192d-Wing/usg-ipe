//! Borrowed byte operations for keyed digest owners.

/// Read a byte range from initialized little-endian words into its destination.
///
/// # Panics
/// Panics when the range is outside the word slice.
#[cfg(target_endian = "little")]
pub fn copy_from_le_words(dst: &mut [u8], src: &[u64], offset: usize) {
    let bytes = src.len() * size_of::<u64>();
    assert!(offset <= bytes && dst.len() <= bytes - offset);
    // SAFETY: The source words are initialized, and the shared borrow
    // covers the checked byte range. u8 has no alignment requirement.
    let src =
        unsafe { core::slice::from_raw_parts(src.as_ptr().cast::<u8>().add(offset), dst.len()) };
    copy(dst, src);
}

/// Write bytes into a checked range of initialized little-endian words.
///
/// # Panics
/// Panics when the range is outside the word slice.
#[cfg(target_endian = "little")]
pub fn copy_to_le_words(dst: &mut [u64], offset: usize, src: &[u8]) {
    let bytes = dst.len() * size_of::<u64>();
    assert!(offset <= bytes && src.len() <= bytes - offset);
    // SAFETY: The exclusive borrow covers the checked byte range and
    // writing any byte pattern preserves validity of the u64 words.
    let dst = unsafe {
        core::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<u8>().add(offset), src.len())
    };
    copy(dst, src);
}

/// Copy equal-length buffers without keeping secret byte operands in work registers.
///
/// # Panics
/// Panics when the lengths differ.
pub fn copy(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len());
    #[cfg(all(
        feature = "zeroize",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    // SAFETY: Equal-length exclusive and shared borrows cover every byte.
    unsafe {
        copy_leaf(dst.as_mut_ptr(), src.as_ptr(), dst.len())
    };
    #[cfg(not(all(
        feature = "zeroize",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )))]
    dst.copy_from_slice(src);
}

/// Apply a public XOR mask in place and clear the working byte before returning.
pub fn xor_pad(dst: &mut [u8], mask: u8) {
    #[cfg(all(
        feature = "zeroize",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    // SAFETY: The borrowed slice covers all writes and the mask is public.
    unsafe {
        xor_leaf(dst.as_mut_ptr(), dst.len(), u32::from(mask))
    };
    #[cfg(not(all(
        feature = "zeroize",
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )))]
    dst.iter_mut().for_each(|byte| *byte ^= mask);
}

#[cfg(all(feature = "zeroize", target_os = "linux", target_arch = "x86_64"))]
#[unsafe(naked)]
unsafe extern "C" fn copy_leaf(dst: *mut u8, src: *const u8, len: usize) {
    core::arch::naked_asm!(
        "test rdx, rdx",
        "jz 3f",
        "2:",
        "mov al, [rsi]",
        "mov [rdi], al",
        "inc rsi",
        "inc rdi",
        "dec rdx",
        "jnz 2b",
        "3:",
        "xor eax, eax",
        "cmp eax, eax",
        "ret",
    );
}

#[cfg(all(feature = "zeroize", target_os = "linux", target_arch = "x86_64"))]
#[unsafe(naked)]
unsafe extern "C" fn xor_leaf(dst: *mut u8, len: usize, mask: u32) {
    core::arch::naked_asm!(
        "test rsi, rsi",
        "jz 3f",
        "2:",
        "xor byte ptr [rdi], dl",
        "inc rdi",
        "dec rsi",
        "jnz 2b",
        "3:",
        "cmp edx, edx",
        "ret",
    );
}

#[cfg(all(feature = "zeroize", target_os = "linux", target_arch = "aarch64"))]
#[unsafe(naked)]
unsafe extern "C" fn copy_leaf(dst: *mut u8, src: *const u8, len: usize) {
    core::arch::naked_asm!(
        "cbz x2, 3f",
        "2:",
        "ldrb w3, [x1], #1",
        "strb w3, [x0], #1",
        "subs x2, x2, #1",
        "b.ne 2b",
        "3:",
        "mov x3, xzr",
        "cmp wzr, wzr",
        "ret",
    );
}

#[cfg(all(feature = "zeroize", target_os = "linux", target_arch = "aarch64"))]
#[unsafe(naked)]
unsafe extern "C" fn xor_leaf(dst: *mut u8, len: usize, mask: u32) {
    core::arch::naked_asm!(
        "cbz x1, 3f",
        "2:",
        "ldrb w3, [x0]",
        "eor w3, w3, w2",
        "strb w3, [x0], #1",
        "subs x1, x1, #1",
        "b.ne 2b",
        "3:",
        "mov x3, xzr",
        "cmp wzr, wzr",
        "ret",
    );
}

/// Test all 32 bytes with fixed memory accesses and clear the reduction registers.
#[cfg(all(
    feature = "zeroize",
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
pub fn is_zero_32(bytes: &[u8; 32]) -> bool {
    // SAFETY: The borrow covers the four unaligned word loads.
    unsafe { is_zero_32_leaf(bytes.as_ptr()) != 0 }
}

#[cfg(all(feature = "zeroize", target_os = "linux", target_arch = "x86_64"))]
#[unsafe(naked)]
unsafe extern "C" fn is_zero_32_leaf(bytes: *const u8) -> u32 {
    core::arch::naked_asm!(
        "mov rdx, [rdi]",
        "or rdx, [rdi + 8]",
        "or rdx, [rdi + 16]",
        "or rdx, [rdi + 24]",
        "mov eax, 0",
        "sete al",
        "xor edx, edx",
        "cmp edx, edx",
        "ret",
    );
}

#[cfg(all(feature = "zeroize", target_os = "linux", target_arch = "aarch64"))]
#[unsafe(naked)]
unsafe extern "C" fn is_zero_32_leaf(bytes: *const u8) -> u32 {
    core::arch::naked_asm!(
        "ldp x1, x2, [x0]",
        "ldp x3, x4, [x0, #16]",
        "orr x1, x1, x2",
        "orr x3, x3, x4",
        "orr x1, x1, x3",
        "cmp x1, #0",
        "cset w0, eq",
        "mov x1, xzr",
        "mov x2, xzr",
        "mov x3, xzr",
        "mov x4, xzr",
        "cmp wzr, wzr",
        "ret",
    );
}
