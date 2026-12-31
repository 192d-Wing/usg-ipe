#[cfg(any(test, not(feature = "zeroize")))]
use crate::param::MaskSamplingSize;
use crate::{
    algebra::{BaseField, Elem, Int, NttMatrix, NttPolynomial, NttVector, Polynomial, Vector},
    crypto::{G, H},
    param::Eta,
};
use hybrid_array::Array;
use module_lattice::{ArraySize, Field, Truncate};
use shake::digest::Update;
#[cfg(feature = "zeroize")]
use zeroize::{Zeroize, Zeroizing};

// Algorithm 14 CoeffFromThreeBytes
fn coeff_from_three_bytes(b: [u8; 3]) -> Option<Elem> {
    let b0: Int = b[0].into();
    let b1: Int = b[1].into();
    let b2: Int = b[2].into();

    let b2p = if b2 > 127 { b2 - 128 } else { b2 };

    let z = (b2p << 16) + (b1 << 8) + b0;
    (z < BaseField::Q).then_some(Elem::new(z))
}

// Algorithm 15 CoeffFromHalfByte, writing accepted coefficients directly.
#[inline(never)]
fn append_bounded_byte(poly: &mut Polynomial, mut filled: usize, byte: u8, eta: Eta) -> usize {
    for shift in [0, 4] {
        let Some(output) = poly.0.get_mut(filled) else {
            break;
        };
        let nibble = u32::from((byte >> shift) & 15);
        let (limit, eta, residue) = match eta {
            // floor(13 * nibble / 64) is floor(nibble / 5) for all 16 inputs.
            Eta::Two => (15u32, 2u32, nibble - 5 * ((13 * nibble) >> 6)),
            Eta::Four => (9, 4, nibble),
        };
        if nibble < limit {
            let signed = eta.wrapping_sub(residue);
            let canonical = signed.wrapping_add(BaseField::Q & 0u32.wrapping_sub(signed >> 31));
            *output = Elem::new(canonical);
            filled += 1;
        }
    }
    filled
}

// Algorithm 29 SampleInBall
pub(crate) fn sample_in_ball(rho: &[u8], tau: usize) -> Polynomial {
    let mut c = Polynomial::default();
    sample_in_ball_into(rho, tau, &mut c);
    c
}

#[inline(never)]
pub(crate) fn sample_in_ball_into(rho: &[u8], tau: usize, c: &mut Polynomial) {
    assert!(tau <= 64, "SampleInBall has 64 sign bits");
    c.0.fill(Elem::new(0));

    #[cfg(all(
        feature = "zeroize",
        target_os = "linux",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    ))]
    if rho.len() < 136 {
        shake::with_short_shake256(rho, |reader| {
            fill_challenge(tau, c, |out| reader.read(out));
        });
        return;
    }

    let mut ctx = H::default();
    ctx.absorb(rho);
    fill_challenge(tau, c, |out| {
        ctx.squeeze(out);
    });
}

fn fill_challenge(tau: usize, c: &mut Polynomial, mut squeeze: impl FnMut(&mut [u8])) {
    #[cfg(feature = "zeroize")]
    let mut s = Zeroizing::new([0u8; 8]);
    #[cfg(not(feature = "zeroize"))]
    let mut s = [0u8; 8];
    squeeze(&mut s[..]);

    // h = bytes_to_bits(s)
    #[cfg(feature = "zeroize")]
    let mut j = Zeroizing::new([0u8; 1]);
    #[cfg(not(feature = "zeroize"))]
    let mut j = [0u8; 1];
    for i in (256 - tau)..256 {
        let sign_bit = i + tau - 256;
        loop {
            squeeze(&mut j[..]);
            if challenge_step(c, &mut j, &s, i, sign_bit) {
                break;
            }
        }
    }
}

fn challenge_step(c: &mut Polynomial, j: &mut [u8; 1], s: &[u8; 8], i: usize, bit: usize) -> bool {
    #[cfg(all(
        feature = "zeroize",
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    ))]
    {
        module_lattice::ml_dsa_arithmetic::challenge_step(
            &mut c.0,
            j,
            s,
            Truncate::truncate(i),
            Truncate::truncate(bit),
        )
    }
    #[cfg(not(all(
        feature = "zeroize",
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    )))]
    {
        let j = usize::from(j[0]);
        if j > i {
            return false;
        }
        c.0[i] = c.0[j];
        c.0[j] = if s[bit >> 3] & (1 << (bit & 7)) != 0 {
            Elem::new(BaseField::Q - 1)
        } else {
            Elem::new(1)
        };
        true
    }
}

// Algorithm 30 RejNTTPoly
fn rej_ntt_poly(rho: &[u8], r: u8, s: u8) -> NttPolynomial {
    let mut j = 0;
    let mut ctx = G::default();
    ctx.absorb(rho).absorb(&[s]).absorb(&[r]);
    let mut a = NttPolynomial::default();

    // Squeeze 840 bytes (5 SHAKE128 blocks) in a single call rather than 3 bytes
    // at a time.  The rejection probability is ~0.098%, so 280 candidates are
    // almost always sufficient while requiring the same 5 Keccak-f permutations.
    let mut buf = [0u8; 840];
    ctx.squeeze(&mut buf);

    for chunk in buf.chunks_exact(3) {
        if let Some(x) = coeff_from_three_bytes([chunk[0], chunk[1], chunk[2]]) {
            a.0[j] = x;
            j += 1;
            if j == 256 {
                break;
            }
        }
    }

    // Fallback: astronomically unlikely (~10^-44), but required for correctness.
    let mut tmp = [0u8; 3];
    while j < 256 {
        ctx.squeeze(&mut tmp);
        if let Some(x) = coeff_from_three_bytes(tmp) {
            a.0[j] = x;
            j += 1;
        }
    }
    #[cfg(feature = "zeroize")]
    {
        buf.zeroize();
        tmp.zeroize();
    }
    a
}

// Algorithm 31 RejBoundedPoly
fn rej_bounded_poly(rho: &[u8], eta: Eta, r: u16) -> Polynomial {
    let mut a = Polynomial::default();
    rej_bounded_poly_into(rho, eta, r, &mut a);
    a
}

#[inline(never)]
fn rej_bounded_poly_into(rho: &[u8], eta: Eta, r: u16, a: &mut Polynomial) {
    let mut j = 0;
    let mut ctx = H::default();
    let sponge = ctx.updatable();
    sponge.update(rho);
    sponge.update(&r.to_le_bytes());

    // The reference implementation uses 136 bytes (1 SHAKE256 block) for eta=2 and 272 bytes (2 blocks) for eta=4.
    #[cfg(feature = "zeroize")]
    let mut buf = Zeroizing::new([0u8; 272]);
    #[cfg(not(feature = "zeroize"))]
    let mut buf = [0u8; 272];
    ctx.squeeze(&mut buf[..]);

    for &byte in buf.iter() {
        j = append_bounded_byte(a, j, byte, eta);
        if j == 256 {
            return;
        }
    }

    // Fallback: astronomically unlikely, but required for correctness.
    #[cfg(feature = "zeroize")]
    let mut tmp = Zeroizing::new([0u8; 1]);
    #[cfg(not(feature = "zeroize"))]
    let mut tmp = [0u8; 1];
    while j < 256 {
        ctx.squeeze(&mut tmp[..]);
        j = append_bounded_byte(a, j, tmp[0], eta);
    }
}

// Algorithm 32 ExpandA
pub(crate) fn expand_a<K: ArraySize, L: ArraySize>(rho: &[u8]) -> NttMatrix<K, L> {
    NttMatrix::from_fn(|r| {
        NttVector::new(Array::from_fn(|s| {
            rej_ntt_poly(rho, Truncate::truncate(r), Truncate::truncate(s))
        }))
    })
}

// Algorithm 33 ExpandS
//
// We only do half of the algorithm here, because it's inconvenient to return two vectors of
// different sizes.  So the caller has to call twice:
//
//    let s1 = Vector::<K>::expand_s(rho, 0);
//    let s2 = Vector::<L>::expand_s(rho, L::USIZE);
pub(crate) fn expand_s<K: ArraySize>(rho: &[u8], eta: Eta, base: usize) -> Vector<K> {
    Vector::new(Array::from_fn(|r| {
        let r = Truncate::truncate(r + base);
        rej_bounded_poly(rho, eta, r)
    }))
}

#[cfg(feature = "zeroize")]
pub(crate) fn expand_s_into<K: ArraySize>(rho: &[u8], eta: Eta, base: usize, out: &mut Vector<K>) {
    for (r, poly) in out.0.iter_mut().enumerate() {
        rej_bounded_poly_into(rho, eta, Truncate::truncate(r + base), poly);
    }
}

// Algorithm 34 ExpandMask
#[cfg(any(test, not(feature = "zeroize")))]
pub(crate) fn expand_mask<K, Gamma1>(rho: &[u8], mu: u16) -> Vector<K>
where
    K: ArraySize,
    Gamma1: MaskSamplingSize,
{
    Vector::new(Array::from_fn(|r| {
        let r: u16 = Truncate::truncate(r);
        let v = expand_mask_xof::<Gamma1>(rho, mu + r);

        Gamma1::unpack(&v)
    }))
}

/// Expand one mask polynomial's seed before decoding it into coefficients.
#[inline]
#[cfg(any(test, not(feature = "zeroize")))]
pub(crate) fn expand_mask_xof<Gamma1: MaskSamplingSize>(
    rho: &[u8],
    nonce: u16,
) -> Array<u8, Gamma1::SampleSize> {
    H::default()
        .absorb(rho)
        .absorb(&nonce.to_le_bytes())
        .squeeze_new::<Gamma1::SampleSize>()
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
mod test {
    use super::*;
    use hybrid_array::typenum::{U16, U256};

    fn max_abs_1(p: &Polynomial) -> bool {
        p.0.iter()
            .all(|x| x.0 == 0 || x.0 == 1 || x.0 == BaseField::Q - 1)
    }

    fn hamming_weight(p: &Polynomial) -> usize {
        p.0.iter().filter(|x| x.0 != 0).count()
    }

    // Verify that SampleInBall returns a polynomial with the following properties:
    //   a. All coefficients are from {-1, 0, 1}
    //   b. Hamming weight is exactly tau
    //
    // We test 256 samples for each value of
    #[test]
    fn test_sample_in_ball() {
        for tau in 1..65 {
            for seed in 0_usize..255 {
                let rho = ((tau as u16) << 8) + (seed as u16);
                let p = sample_in_ball(&rho.to_be_bytes(), tau);
                assert_eq!(hamming_weight(&p), tau);
                assert!(max_abs_1(&p));
            }
        }
    }

    // Verify that RejNTTPoly produces samples that are in the proper range, and roughly uniform.
    // For the "roughly uniform" criterion,
    #[test]
    fn test_rej_ntt_poly() {
        let sample: Array<Array<Elem, U256>, U16> = Array::from_fn(|i| {
            let i = i as u8;
            let rho = [i; 32];
            rej_ntt_poly(&rho, i, i + 1).0
        });

        let sample = sample.as_flattened();

        let all_in_range = sample.iter().all(|x| x.0 < BaseField::Q);
        assert!(all_in_range);

        // TODO measure uniformity
    }

    #[test]
    fn test_sample_cbd() {
        let rho = [0; 32];

        // Eta = 2
        let sample = rej_bounded_poly(&rho, Eta::Two, 0).0;
        let all_in_range = sample.iter().map(|x| *x + Elem::new(2)).all(|x| x.0 < 5);
        assert!(all_in_range);
        // TODO measure uniformity

        // Eta = 4
        let sample = rej_bounded_poly(&rho, Eta::Four, 0).0;
        let all_in_range = sample.iter().map(|x| *x + Elem::new(4)).all(|x| x.0 < 9);
        assert!(all_in_range);
        // TODO measure uniformity
    }
}
