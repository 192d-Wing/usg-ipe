//! Borrowed FIPS 204 transforms using the existing Montgomery constants.

use super::{MontgomeryField, Zetas, pointwise_max_terms};
use crate::{Elem, Field, NttPolynomial};
use array::{Array, typenum::U256};
use zeroize::Zeroizing;

const Q: u32 = 8_380_417;

#[cfg_attr(target_arch = "aarch64", path = "ml_dsa/aarch64.rs")]
#[cfg_attr(target_arch = "x86_64", path = "ml_dsa/x86_64.rs")]
mod imp;

/// Transform a polynomial directly into the caller's output owner.
/// The signed working polynomial has a single zeroizing owner.
pub fn transform<F: Field<Int = u32>, const INVERSE: bool>(
    input: &Array<Elem<F>, U256>,
    zetas: &Zetas<i32, 256>,
    output: &mut Array<Elem<F>, U256>,
) {
    assert_eq!(F::Q, Q);
    assert_eq!(zetas.q.cast_unsigned(), Q);
    let mut lanes = Zeroizing::new([0i32; 256]);
    // SAFETY: Both borrows cover 256 words. The input element is transparent.
    unsafe {
        imp::finish::<false, false>(lanes.as_mut_ptr().cast(), input.as_ptr().cast(), 0, 0);
    }

    let mut k = if INVERSE { 255 } else { 1 };
    for layer in 0..8 {
        let half = if INVERSE { 1 << layer } else { 128 >> layer };
        for block in lanes.chunks_exact_mut(2 * half) {
            let (left, right) = block.split_at_mut(half);
            // SAFETY: The two disjoint slices each cover half of this block.
            unsafe {
                imp::butterfly::<INVERSE>(
                    left.as_mut_ptr(),
                    right.as_mut_ptr(),
                    half,
                    zetas.zetas[k],
                    zetas.zetas_qinv[k],
                );
            }
            if INVERSE {
                k -= 1;
            } else {
                k += 1;
            }
        }
    }
    // SAFETY: Both borrows cover 256 words. The output element is transparent.
    unsafe {
        imp::finish::<true, INVERSE>(
            output.as_mut_ptr().cast(),
            lanes.as_ptr().cast(),
            zetas.inv_scale,
            zetas.inv_scale_qinv,
        );
    }
}

/// Compute a pointwise dot product into the caller's result owner.
pub fn pointwise<F: MontgomeryField<Int = u32, Lane = i32>>(
    lhs: &[NttPolynomial<F>],
    rhs: &[NttPolynomial<F>],
    output: &mut NttPolynomial<F>,
) {
    let params = F::MONTGOMERY;
    assert_eq!(F::Q, Q);
    assert_eq!(lhs.len(), rhs.len());
    assert!(lhs.len() <= pointwise_max_terms::<F>());
    let mut lanes = Zeroizing::new([0i32; 256]);
    for (left, right) in lhs.iter().zip(rhs) {
        // SAFETY: Each borrow covers an aligned row of 256 words.
        unsafe {
            imp::accumulate(
                lanes.as_mut_ptr(),
                left.0.as_ptr().cast(),
                right.0.as_ptr().cast(),
                params.qinv,
            );
        }
    }
    // SAFETY: Both borrows cover 256 words. Scaling and canonicalization use
    // the same Montgomery constants as the generic implementation.
    unsafe {
        imp::finish::<true, true>(
            output.0.as_mut_ptr().cast(),
            lanes.as_ptr().cast(),
            params.r2,
            params.r2_qinv,
        );
    }
}
