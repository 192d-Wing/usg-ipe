//! FIPS 204 Algorithm 7 signing workspace.

use super::{ExpandedSigningKey, H, MaybeBox, MlDsaParams, Signature, signing_nonces};
use crate::{
    B32, B64,
    algebra::{AlgebraExt, BaseField, Elem, NttPolynomial, NttVector, Polynomial, Vector},
    hint::Hint,
    ntt::{ntt_into, ntt_inverse_into, ntt_vector_into, pointwise_into},
    param::{EncodedCTilde, EncodedW1, MaskSamplingSize, SpecQ},
    sampling::sample_in_ball_into,
};
use core::slice;
use hybrid_array::{
    Array,
    typenum::{U256, Unsigned},
};
use module_lattice::{Field, Truncate};
use signature::Error;
use zeroize::{Zeroize, Zeroizing};

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_abi = "softfloat"))
    ),
))]
use module_lattice::{ml_dsa_arithmetic, ml_dsa_hint};

struct Attempt<P: MlDsaParams> {
    y_z: Vector<P::L>,
    y_hat: NttVector<P::L>,
    w_r: Vector<P::K>,
    w1: Vector<P::K>,
    product: NttPolynomial,
    row: Polynomial,
    challenge: EncodedCTilde<P>,
    hint: Array<Array<bool, U256>, P::K>,
}

impl<P: MlDsaParams> Zeroize for Attempt<P> {
    #[inline(never)]
    fn zeroize(&mut self) {
        self.y_z.zeroize();
        self.y_hat.zeroize();
        self.w_r.zeroize();
        self.w1.zeroize();
        self.product.zeroize();
        self.row.zeroize();
        self.challenge.zeroize();
        self.hint.zeroize();
    }
}

impl<P: MlDsaParams> ExpandedSigningKey<P> {
    #[inline(never)]
    pub(super) fn try_raw_sign_mu(&self, mu: &B64, rnd: &B32) -> Result<Signature<P>, Error> {
        let mut seed = Zeroizing::new(B64::default());
        H::default()
            .absorb(&self.K)
            .absorb(rnd)
            .absorb(mu)
            .squeeze(&mut seed[..]);

        for nonce in signing_nonces::<P>() {
            let mut work = Zeroizing::new(Attempt::<P> {
                y_z: Vector::default(),
                y_hat: NttVector::default(),
                w_r: Vector::default(),
                w1: Vector::default(),
                product: NttPolynomial::default(),
                row: Polynomial::default(),
                challenge: Array::default(),
                hint: Array::default(),
            });
            if work.run(self, mu, &seed, nonce) {
                return Ok(Signature {
                    c_tilde: work.challenge.clone(),
                    z: MaybeBox::new(work.y_z.mod_plus_minus::<SpecQ>()),
                    h: Hint(MaybeBox::new(work.hint.clone())),
                });
            }
        }
        Err(Error::new())
    }
}

impl<P: MlDsaParams> Attempt<P> {
    #[inline(never)]
    fn run(&mut self, key: &ExpandedSigningKey<P>, mu: &B64, seed: &B64, nonce: u16) -> bool {
        self.sample_mask(seed, nonce);
        self.commitment(key, mu);
        let mut challenge_hat = Zeroizing::new(NttPolynomial::default());
        sample_in_ball_into(&self.challenge, P::TAU, &mut self.row);
        ntt_into(&self.row, &mut challenge_hat);

        self.response(&challenge_hat, key);
        if !self.response_within_bounds() {
            return false;
        }
        self.make_hint(&challenge_hat, &key.t0_hat)
    }

    fn response_within_bounds(&self) -> bool {
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_abi = "softfloat"))
            )
        ))]
        if const { ml_dsa_hint::supports(BaseField::Q, P::Gamma2::U32, P::TwoGamma2::U32) } {
            return ml_dsa_arithmetic::response_within_bounds(
                &self.y_z.0,
                P::GAMMA1_MINUS_BETA,
                &self.w_r.0,
                P::GAMMA2_MINUS_BETA,
            );
        }

        self.y_z.0.iter().map(norm).max().unwrap_or_default() < P::GAMMA1_MINUS_BETA
            && self.low_norm() < P::GAMMA2_MINUS_BETA
    }

    #[inline(never)]
    fn low_norm(&self) -> u32 {
        self.w_r
            .0
            .iter()
            .flat_map(|row| row.0.iter())
            .map(|r| decompose::<P>(r.0).1.unsigned_abs())
            .max()
            .unwrap_or_default()
    }

    #[inline(never)]
    fn sample_mask(&mut self, seed: &B64, nonce: u16) {
        let mut bytes =
            Zeroizing::new(Array::<u8, <P::Gamma1 as MaskSamplingSize>::SampleSize>::default());
        for (index, row) in self.y_z.0.iter_mut().enumerate() {
            let index: u16 = Truncate::truncate(index);
            H::default()
                .absorb(seed)
                .absorb(&(nonce + index).to_le_bytes())
                .squeeze(&mut bytes[..]);
            P::Gamma1::unpack_into(&bytes, row);
        }
    }

    #[inline(never)]
    fn commitment(&mut self, key: &ExpandedSigningKey<P>, mu: &B64) {
        ntt_vector_into(&self.y_z, &mut self.y_hat);
        for (index, (w, high)) in self.w_r.0.iter_mut().zip(&mut self.w1.0).enumerate() {
            key.A_hat
                .multiply_row_into(index, &self.y_hat, &mut self.product);
            ntt_inverse_into(&self.product, w);
            #[cfg(all(
                target_os = "linux",
                any(
                    target_arch = "x86_64",
                    all(target_arch = "aarch64", not(target_abi = "softfloat"))
                )
            ))]
            if const { ml_dsa_hint::supports(BaseField::Q, P::Gamma2::U32, P::TwoGamma2::U32) } {
                ml_dsa_arithmetic::high_bits(&mut high.0, &w.0);
                continue;
            }
            for (high, coefficient) in high.0.iter_mut().zip(&w.0) {
                *high = Elem::new(decompose::<P>(coefficient.0).0);
            }
        }
        let mut encoded = Zeroizing::new(EncodedW1::<P>::default());
        P::encode_w1_into(&self.w1, &mut encoded);
        H::default()
            .absorb(mu)
            .absorb(&encoded[..])
            .squeeze(&mut self.challenge);
    }

    #[inline(never)]
    fn response(&mut self, challenge_hat: &NttPolynomial, key: &ExpandedSigningKey<P>) {
        for (z, s1) in self.y_z.0.iter_mut().zip(&key.s1_hat.0) {
            product_row(challenge_hat, s1, &mut self.product, &mut self.row);
            update_response::<true>(z, &self.row);
        }
        for (r, s2) in self.w_r.0.iter_mut().zip(&key.s2_hat.0) {
            product_row(challenge_hat, s2, &mut self.product, &mut self.row);
            update_response::<false>(r, &self.row);
        }
    }

    #[inline(never)]
    fn make_hint(&mut self, challenge_hat: &NttPolynomial, t0_hat: &NttVector<P::K>) -> bool {
        let mut within_bound = Zeroizing::new(true);
        let mut weight = Zeroizing::new(0usize);
        for ((r, t0), hint) in self.w_r.0.iter().zip(&t0_hat.0).zip(&mut self.hint) {
            product_row(challenge_hat, t0, &mut self.product, &mut self.row);
            hint_row::<P>(r, &self.row, hint, &mut weight, &mut within_bound);
        }
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", not(target_abi = "softfloat"))
            ),
        ))]
        if const { ml_dsa_hint::supports(BaseField::Q, P::Gamma2::U32, P::TwoGamma2::U32) } {
            return ml_dsa_hint::finish_hint(&mut weight, &mut within_bound, P::Omega::USIZE);
        }
        *within_bound && *weight <= P::Omega::USIZE
    }
}

fn update_response<const ADD: bool>(out: &mut Polynomial, rhs: &Polynomial) {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    ))]
    {
        ml_dsa_arithmetic::response::<_, ADD>(&mut out.0, &rhs.0);
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    )))]
    for (out, rhs) in out.0.iter_mut().zip(&rhs.0) {
        let value = if ADD {
            out.0.wrapping_add(rhs.0).wrapping_sub(BaseField::Q)
        } else {
            out.0.wrapping_sub(rhs.0)
        };
        *out = Elem::new(canonical(value));
    }
}

fn product_row(
    lhs: &NttPolynomial,
    rhs: &NttPolynomial,
    product: &mut NttPolynomial,
    row: &mut Polynomial,
) {
    pointwise_into(slice::from_ref(lhs), slice::from_ref(rhs), product);
    ntt_inverse_into(product, row);
}

#[inline(never)]
fn norm(row: &Polynomial) -> u32 {
    row.0
        .iter()
        .map(|x| x.0.min(BaseField::Q - x.0))
        .max()
        .unwrap_or_default()
}

#[inline(always)]
fn hint_row<P: MlDsaParams>(
    r: &Polynomial,
    ct0: &Polynomial,
    hint: &mut Array<bool, U256>,
    weight: &mut usize,
    within_bound: &mut bool,
) {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        ),
    ))]
    if const { ml_dsa_hint::supports(BaseField::Q, P::Gamma2::U32, P::TwoGamma2::U32) } {
        for ((r, ct0), hint) in r.0.iter().zip(&ct0.0).zip(hint) {
            ml_dsa_hint::write_hint(&r.0, &ct0.0, hint, weight, within_bound);
        }
        return;
    }

    record_norm::<P>(ct0, within_bound);
    for ((r, ct0), hint) in r.0.iter().zip(&ct0.0).zip(hint) {
        write_hint::<P>(r, ct0, hint, weight);
    }
}

#[inline(never)]
fn record_norm<P: MlDsaParams>(row: &Polynomial, within_bound: &mut bool) {
    *within_bound &= norm(row) < P::Gamma2::U32;
}

// Keep the two decompositions in a single bounded leaf. The row loop must
// not materialize vectorized intermediate coefficients in an extra spill frame.
#[inline(never)]
fn write_hint<P: MlDsaParams>(r: &Elem, ct0: &Elem, out: &mut bool, weight: &mut usize) {
    let sum = canonical(r.0.wrapping_add(ct0.0).wrapping_sub(BaseField::Q));
    // MakeHint(-ct0, r + ct0) compares HighBits(r + ct0) with HighBits(r).
    *out = decompose::<P>(sum).0 != decompose::<P>(r.0).0;
    *weight = weight.wrapping_add(usize::from(*out));
}

/// Map a signed value in [-q, q) into [0, q).
#[inline(always)]
fn canonical(value: u32) -> u32 {
    value.wrapping_add(BaseField::Q & 0u32.wrapping_sub(value >> 31))
}

// FIPS 204 Algorithm 36. The public divisor is a compile-time constant.
// The bias keeps the positive tie. If the rounded multiple is q-1,
// HighBits wraps to zero and LowBits subtracts one.
#[inline(always)]
#[allow(
    clippy::integer_division_remainder_used,
    reason = "parameter-set constant"
)]
fn decompose<P: MlDsaParams>(value: u32) -> (u32, i32) {
    let modulus = P::TwoGamma2::U32;
    let high = (value + (modulus / 2 - 1)) / modulus;
    let multiple = high * modulus;
    let edge = u32::from(multiple == BaseField::Q - 1);
    let low = value
        .wrapping_sub(multiple)
        .wrapping_sub(edge)
        .cast_signed();
    // The unwrapped high part ranges from zero to the public number of
    // high-bit values, inclusive. Reduce it modulo that count directly.
    // For ML-DSA-65 and -87 this is a four-bit mask.
    (high % ((BaseField::Q - 1) / modulus), low)
}
