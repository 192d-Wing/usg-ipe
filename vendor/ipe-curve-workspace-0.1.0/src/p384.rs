use crate::{
    RAW_ONE,
    field::{Element, Modulus, Workspace},
    invert, read_public,
};

// Public domain parameters in radix 2^32 and Montgomery form.
static MODULUS: Modulus = Modulus {
    p: [
        0xffffffff, 0x00000000, 0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff,
        0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    ],
    factor: 0x00000001,
};
const R2: Element = [
    0x00000001, 0xfffffffe, 0x00000000, 0x00000002, 0x00000000, 0xfffffffe, 0x00000000, 0x00000002,
    0x00000001, 0x00000000, 0x00000000, 0x00000000,
];
const ONE: Element = [
    0x00000001, 0xffffffff, 0xffffffff, 0x00000000, 0x00000001, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000,
];
const COEFFICIENT: Element = [
    0x9d412dcc, 0x08118871, 0x7a4c32ec, 0xf729add8, 0x1920022e, 0x77f2209b, 0x94938ae2, 0xe3374bee,
    0x1f022094, 0xb62b21f4, 0x604fbff9, 0xcd08114b,
];
const EXPONENT: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xfd,
];
const ORDER: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

const POINT: [usize; 3] = [0, 1, 2];
const PEER: [usize; 3] = [3, 4, 5];
const DOUBLED: [usize; 3] = [6, 7, 8];
const SUM: [usize; 3] = [9, 10, 11];
const B: usize = 12;
const MONT_ONE: usize = 13;
const RAW: usize = 14;
const INVERSE: usize = 15;

pub fn p384_scalar_is_valid(scalar: &[u8; 48]) -> bool {
    crate::field::p384_scalar_is_valid(scalar, &ORDER)
}

/// Multiply a validated, uncompressed P-384 peer point by a validated scalar.
/// Both coordinates are public for basepoint multiplication. In ECDH only
/// x is written, and its destination must be a secret owner.
pub fn p384_multiply_into(
    scalar: &[u8; 48],
    peer: &[u8; 96],
    x: &mut [u8; 48],
    y: Option<&mut [u8; 48]>,
) {
    let mut w = Workspace::new(&MODULUS);
    w.public(B, &COEFFICIENT);
    w.public(MONT_ONE, &ONE);
    w.public(RAW, &R2);
    w.public(PEER[0], &read_public(&peer[..48], true));
    w.public(PEER[1], &read_public(&peer[48..], true));
    w.mul(PEER[0], PEER[0], RAW);
    w.mul(PEER[1], PEER[1], RAW);
    w.public(PEER[2], &ONE);
    w.public(POINT[1], &ONE);

    for byte in scalar {
        for bit in (0..8).rev() {
            add_point(&mut w, DOUBLED, POINT, POINT);
            add_point(&mut w, SUM, DOUBLED, PEER);
            for i in 0..3 {
                w.copy(POINT[i], DOUBLED[i]);
                w.select(POINT[i], SUM[i], byte, bit, false);
            }
        }
    }

    invert(&mut w, INVERSE, POINT[2], MONT_ONE, &EXPONENT);
    w.public(RAW, &RAW_ONE);
    w.mul(DOUBLED[0], POINT[0], INVERSE);
    w.mul(DOUBLED[0], DOUBLED[0], RAW);
    w.export(DOUBLED[0], x, true);
    if let Some(y) = y {
        w.mul(DOUBLED[1], POINT[1], INVERSE);
        w.mul(DOUBLED[1], DOUBLED[1], RAW);
        w.export(DOUBLED[1], y, true);
    }
}

// Complete homogeneous addition for a = -3, Renes-Costello-Batina algorithm 4.
// The same formula handles doubling and the identity, so the fixed scalar
// loop never selects a formula from secret point values.
fn add_point(w: &mut Workspace, out: [usize; 3], lhs: [usize; 3], rhs: [usize; 3]) {
    const XX: usize = 16;
    const YY: usize = 17;
    const ZZ: usize = 18;
    const XY: usize = 19;
    const YZ: usize = 20;
    const XZ: usize = 21;
    const BZZ3: usize = 22;
    const YM: usize = 23;
    const YP: usize = 24;
    const ZZ3: usize = 25;
    const BXZ3: usize = 26;
    const XX3_M_ZZ3: usize = 27;
    const T: usize = 28;
    const U: usize = 29;
    w.mul(XX, lhs[0], rhs[0]);
    w.mul(YY, lhs[1], rhs[1]);
    w.mul(ZZ, lhs[2], rhs[2]);
    for (a, b, prod_a, prod_b, dst) in [(0, 1, XX, YY, XY), (1, 2, YY, ZZ, YZ), (0, 2, XX, ZZ, XZ)]
    {
        w.add(T, lhs[a], lhs[b]);
        w.add(U, rhs[a], rhs[b]);
        w.mul(dst, T, U);
        w.add(T, prod_a, prod_b);
        w.sub(dst, dst, T);
    }
    w.mul(T, B, ZZ);
    w.sub(T, XZ, T);
    w.add(U, T, T);
    w.add(BZZ3, U, T);
    w.sub(YM, YY, BZZ3);
    w.add(YP, YY, BZZ3);
    w.add(T, ZZ, ZZ);
    w.add(ZZ3, T, ZZ);
    w.mul(T, B, XZ);
    w.add(U, ZZ3, XX);
    w.sub(T, T, U);
    w.add(U, T, T);
    w.add(BXZ3, U, T);
    w.add(T, XX, XX);
    w.add(T, T, XX);
    w.sub(XX3_M_ZZ3, T, ZZ3);

    w.mul(T, YP, XY);
    w.mul(U, YZ, BXZ3);
    w.sub(out[0], T, U);
    w.mul(T, YP, YM);
    w.mul(U, XX3_M_ZZ3, BXZ3);
    w.add(out[1], T, U);
    w.mul(T, YM, YZ);
    w.mul(U, XY, XX3_M_ZZ3);
    w.add(out[2], T, U);
}
