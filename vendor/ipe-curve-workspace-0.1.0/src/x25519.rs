use crate::{
    RAW_ONE,
    field::{Element, Modulus, Workspace},
    invert, read_public,
};

// Public domain parameters in radix 2^32 and Montgomery form.
static MODULUS: Modulus = Modulus {
    p: [
        0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
        0x7fffffff, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    ],
    factor: 0x286bca1b,
};
const R2: Element = [
    0x0000d658, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000,
];
const ONE: Element = [
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000026, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000,
];
const COEFFICIENT: Element = [
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00468ba6, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000,
];
const EXPONENT: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xeb,
];

const X1: usize = 0;
const X2: usize = 1;
const Z2: usize = 2;
const X3: usize = 3;
const Z3: usize = 4;
const A24: usize = 5;
const MONT_ONE: usize = 6;
const RAW: usize = 7;
const INVERSE: usize = 8;

/// RFC 7748 X25519 with all field and scalar-bit operations inside scrubbed
/// leaves. The caller owns the output and applies the all-zero policy.
pub fn x25519_into(scalar: &[u8; 32], peer: &[u8; 32], output: &mut [u8; 32]) {
    let mut w = Workspace::new(&MODULUS);
    let mut input = read_public(peer, false);
    input[7] &= 0x7fff_ffff;
    w.public(RAW, &R2);
    w.public(X1, &input);
    w.mul(X1, X1, RAW);
    w.public(MONT_ONE, &ONE);
    w.public(X2, &ONE);
    w.copy(X3, X1);
    w.public(Z3, &ONE);
    w.public(A24, &COEFFICIENT);

    // Swap before and after each step, which is equivalent to merging adjacent swaps.
    for index in (0..255).rev() {
        let (byte, bit) = match index {
            0..=2 => (&0, 0),
            254 => (&1, 0),
            _ => (&scalar[index / 8], (index % 8) as u32),
        };
        w.select(X2, X3, byte, bit, true);
        w.select(Z2, Z3, byte, bit, true);
        step(&mut w);
        w.select(X2, X3, byte, bit, true);
        w.select(Z2, Z3, byte, bit, true);
    }

    invert(&mut w, INVERSE, Z2, MONT_ONE, &EXPONENT);
    w.public(RAW, &RAW_ONE);
    w.mul(X2, X2, INVERSE);
    w.mul(X2, X2, RAW);
    w.export(X2, output, false);
}

fn step(w: &mut Workspace) {
    const A: usize = 9;
    const AA: usize = 10;
    const B: usize = 11;
    const BB: usize = 12;
    const E: usize = 13;
    const C: usize = 14;
    const D: usize = 15;
    const DA: usize = 16;
    const CB: usize = 17;
    const T: usize = 18;
    w.add(A, X2, Z2);
    w.mul(AA, A, A);
    w.sub(B, X2, Z2);
    w.mul(BB, B, B);
    w.sub(E, AA, BB);
    w.add(C, X3, Z3);
    w.sub(D, X3, Z3);
    w.mul(DA, D, A);
    w.mul(CB, C, B);
    w.add(T, DA, CB);
    w.mul(X3, T, T);
    w.sub(T, DA, CB);
    w.mul(T, T, T);
    w.mul(Z3, X1, T);
    w.mul(X2, AA, BB);
    w.mul(T, A24, E);
    w.add(T, AA, T);
    w.mul(Z2, E, T);
}
