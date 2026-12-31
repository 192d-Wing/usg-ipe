use zeroize::Zeroizing;

// Radix 2^32, held in u64 slots. Both fields use R = 2^384.
pub type Element = [u64; 12];

#[repr(C)]
pub struct Modulus {
    pub p: Element,
    pub factor: u64,
}

pub struct Workspace {
    slots: Zeroizing<[Element; 40]>,
    scratch: Zeroizing<[u64; 14]>,
    modulus: &'static Modulus,
}

impl Workspace {
    pub fn new(modulus: &'static Modulus) -> Self {
        Self {
            slots: Zeroizing::new([[0; 12]; 40]),
            scratch: Zeroizing::new([0; 14]),
            modulus,
        }
    }

    pub fn public(&mut self, dst: usize, value: &Element) {
        self.slots[dst] = *value;
    }

    fn arithmetic(&mut self, dst: usize, a: usize, b: usize, operation: u32) {
        let base = self.slots.as_mut_ptr();
        assert!(dst < 40 && a < 40 && b < 40);
        // SAFETY: Slots are fixed-sized and bounded above. The leaf consumes
        // both inputs before writing the output, allowing in-place operations.
        unsafe {
            ipe_field_arithmetic(
                base.wrapping_add(dst),
                base.wrapping_add(a),
                base.wrapping_add(b),
                self.modulus,
                &mut self.scratch,
                operation,
            )
        };
    }

    pub fn mul(&mut self, dst: usize, a: usize, b: usize) {
        self.arithmetic(dst, a, b, 0);
    }

    pub fn add(&mut self, dst: usize, a: usize, b: usize) {
        self.arithmetic(dst, a, b, 1);
    }

    pub fn sub(&mut self, dst: usize, a: usize, b: usize) {
        self.arithmetic(dst, a, b, 2);
    }

    pub fn copy(&mut self, dst: usize, src: usize) {
        self.select(dst, src, &1, 0, false);
    }

    pub fn select(&mut self, dst: usize, src: usize, byte: &u8, shift: u32, swap: bool) {
        assert!(dst < 40 && src < 40 && shift < 8);
        let base = self.slots.as_mut_ptr();
        // SAFETY: Both offsets and the bit index are bounded. Equal offsets
        // give a zero difference, including when swapping.
        unsafe {
            ipe_field_select(
                base.wrapping_add(dst),
                base.wrapping_add(src),
                byte,
                shift,
                u32::from(swap),
            )
        };
    }

    pub fn export(&self, src: usize, output: &mut [u8], big_endian: bool) {
        assert!(matches!(output.len(), 32 | 48));
        // SAFETY: At most twelve complete words are read and written.
        unsafe {
            ipe_field_export(
                output.as_mut_ptr(),
                &self.slots[src],
                output.len() / 4,
                u32::from(big_endian),
            )
        };
    }
}

pub fn p384_scalar_is_valid(scalar: &[u8; 48], order: &[u8; 48]) -> bool {
    // SAFETY: Both operands have all 48 bytes required by the fixed leaf.
    unsafe { ipe_p384_scalar_is_valid(scalar, order) != 0 }
}

unsafe extern "C" {
    fn ipe_field_arithmetic(
        dst: *mut Element,
        a: *const Element,
        b: *const Element,
        modulus: &Modulus,
        scratch: &mut [u64; 14],
        operation: u32,
    );

    fn ipe_field_select(dst: *mut Element, src: *mut Element, byte: &u8, bit: u32, swap: u32);
    fn ipe_field_export(dst: *mut u8, src: &Element, count: usize, big_endian: u32);
    fn ipe_p384_scalar_is_valid(scalar: &[u8; 48], order: &[u8; 48]) -> u32;
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("x86_64.s"));
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(include_str!("aarch64.s"));
