#![no_std]

mod field;
mod p384;
mod x25519;

pub use p384::{p384_multiply_into, p384_scalar_is_valid};
pub use x25519::x25519_into;

use field::{Element, Workspace};

const RAW_ONE: Element = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn read_public(input: &[u8], big_endian: bool) -> Element {
    let mut limbs = [0; 12];
    if big_endian {
        for (slot, word) in limbs.iter_mut().zip(input.rchunks_exact(4)) {
            *slot = u32::from_be_bytes(word.try_into().expect("four-byte chunk")).into();
        }
    } else {
        for (slot, word) in limbs.iter_mut().zip(input.chunks_exact(4)) {
            *slot = u32::from_le_bytes(word.try_into().expect("four-byte chunk")).into();
        }
    }
    limbs
}

// The exponent and its bit pattern are public. No field element comes back
// through a Rust value, including during inversion.
fn invert(w: &mut Workspace, dst: usize, src: usize, one: usize, exponent: &[u8]) {
    w.copy(dst, one);
    for byte in exponent {
        for bit in (0..8).rev() {
            w.mul(dst, dst, dst);
            if (byte >> bit) & 1 == 1 {
                w.mul(dst, dst, src);
            }
        }
    }
}
