use crate::algebra::{BaseField, NttPolynomial, NttVector, Polynomial, Vector};
use core::slice;
#[cfg(feature = "zeroize")]
use hybrid_array::{Array, typenum::U256};
use module_lattice::{
    ArraySize, Field, FullySplitNtt, MultiplyNtt,
    montgomery::{self, MontgomeryField, Params, Zetas},
};

impl MontgomeryField for BaseField {
    type Lane = i32;
    const MONTGOMERY: Params<i32> = Params::<i32>::new(Self::Q);

    // The kernels supply |a| < 9q. Since q = 2^23 - 8191, subtracting
    // round(a / 2^23) * q leaves magnitude at most 2^22 + 9 * 8191 < q.
    fn reduce(a: i32) -> i32 {
        let t = (a + (1 << 22)) >> 23;
        a - montgomery::wrapping_mul_u32(t.cast_unsigned(), Self::Q).cast_signed()
    }
}

// FIPS 204 uses zeta = 1753 and all eight butterfly layers.
const ZETAS: Zetas<i32, 256> = Zetas::<i32, 256>::new(BaseField::MONTGOMERY, 1753);

#[cfg(feature = "zeroize")]
#[inline(never)]
pub(crate) fn ntt_into(input: &Polynomial, out: &mut NttPolynomial) {
    transform::<false>(&input.0, &mut out.0);
}

#[cfg(feature = "zeroize")]
pub(crate) fn ntt_vector_into<K: ArraySize>(input: &Vector<K>, out: &mut NttVector<K>) {
    for (input, out) in input.0.iter().zip(out.0.iter_mut()) {
        ntt_into(input, out);
    }
}

#[cfg(feature = "zeroize")]
#[inline(never)]
pub(crate) fn ntt_inverse_into(input: &NttPolynomial, out: &mut Polynomial) {
    transform::<true>(&input.0, &mut out.0);
}

#[cfg(feature = "zeroize")]
fn transform<const INVERSE: bool>(
    input: &Array<crate::algebra::Elem, U256>,
    output: &mut Array<crate::algebra::Elem, U256>,
) {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    ))]
    montgomery::ml_dsa::transform::<_, INVERSE>(input, &ZETAS, output);
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    )))]
    if INVERSE {
        montgomery::ntt_inverse_into(input, &ZETAS, output);
    } else {
        montgomery::ntt_into(input, &ZETAS, output);
    }
}

#[cfg(feature = "zeroize")]
pub(crate) fn pointwise_into(
    lhs: &[NttPolynomial],
    rhs: &[NttPolynomial],
    output: &mut NttPolynomial,
) {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    ))]
    montgomery::ml_dsa::pointwise(lhs, rhs, output);
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", not(target_abi = "softfloat"))
        )
    )))]
    montgomery::pointwise_multiply_accumulate_into(lhs, rhs, output);
}

pub(crate) trait Ntt {
    type Output;
    fn ntt(&self) -> Self::Output;
}

impl Ntt for Polynomial {
    type Output = NttPolynomial;

    // FIPS 204 Algorithm 41
    fn ntt(&self) -> Self::Output {
        NttPolynomial::new(montgomery::ntt(&self.0, &ZETAS))
    }
}

impl<K: ArraySize> Ntt for Vector<K> {
    type Output = NttVector<K>;

    fn ntt(&self) -> Self::Output {
        NttVector::new(self.0.iter().map(Polynomial::ntt).collect())
    }
}

#[allow(clippy::module_name_repetitions)]
pub(crate) trait NttInverse {
    type Output;
    fn ntt_inverse(&self) -> Self::Output;
}

impl NttInverse for NttPolynomial {
    type Output = Polynomial;

    // FIPS 204 Algorithm 42
    fn ntt_inverse(&self) -> Self::Output {
        Polynomial::new(montgomery::ntt_inverse(&self.0, &ZETAS))
    }
}

impl<K: ArraySize> NttInverse for NttVector<K> {
    type Output = Vector<K>;

    fn ntt_inverse(&self) -> Self::Output {
        Vector::new(self.0.iter().map(NttPolynomial::ntt_inverse).collect())
    }
}

// ML-DSA uses all 256 linear factors of X^256 + 1 modulo q.
impl FullySplitNtt for BaseField {}

impl MultiplyNtt for BaseField {
    // Algorithm 45 MultiplyNTT
    fn multiply_ntt(lhs: &NttPolynomial, rhs: &NttPolynomial) -> NttPolynomial {
        montgomery::pointwise_multiply_accumulate(slice::from_ref(lhs), slice::from_ref(rhs))
    }
}

#[cfg(test)]
#[allow(clippy::as_conversions)]
#[allow(clippy::cast_possible_truncation)]
mod test {
    use super::*;
    use hybrid_array::{
        Array,
        typenum::{U2, U3},
    };

    use crate::algebra::*;

    // Multiplication in R_q, modulo X^256 + 1
    fn poly_mul(lhs: &Polynomial, rhs: &Polynomial) -> Polynomial {
        let mut out = Polynomial::default();
        for (i, x) in lhs.0.iter().enumerate() {
            for (j, y) in rhs.0.iter().enumerate() {
                let (sign, index) = if i + j < 256 {
                    (Elem::new(1), i + j)
                } else {
                    (Elem::new(BaseField::Q - 1), i + j - 256)
                };

                out.0[index] = out.0[index] + (sign * *x * *y);
            }
        }
        out
    }

    // A polynomial with only a scalar component, to make simple test cases
    fn const_ntt(x: Int) -> NttPolynomial {
        let mut p = Polynomial::default();
        p.0[0] = Elem::new(x);
        p.ntt()
    }

    #[test]
    fn ntt() {
        let f = Polynomial::new(Array::from_fn(|i| Elem::new(i as Int)));
        let g = Polynomial::new(Array::from_fn(|i| Elem::new((2 * i) as Int)));
        let f_hat = f.ntt();
        let g_hat = g.ntt();

        // Verify that NTT and NTT^-1 are actually inverses
        let f_unhat = f_hat.ntt_inverse();
        assert_eq!(f, f_unhat);

        // Verify that NTT is a homomorphism with regard to addition
        let fg = &f + &g;
        let f_hat_g_hat = &f_hat + &g_hat;
        let fg_unhat = f_hat_g_hat.ntt_inverse();
        assert_eq!(fg, fg_unhat);

        // Verify that NTT is a homomorphism with regard to multiplication
        let fg = poly_mul(&f, &g);
        let f_hat_g_hat = &f_hat * &g_hat;
        let fg_unhat = f_hat_g_hat.ntt_inverse();
        assert_eq!(fg, fg_unhat);
    }

    #[test]
    fn ntt_vector() {
        // Verify vector addition
        let v1: NttVector<U3> = NttVector::new(Array([const_ntt(1), const_ntt(1), const_ntt(1)]));
        let v2: NttVector<U3> = NttVector::new(Array([const_ntt(2), const_ntt(2), const_ntt(2)]));
        let v3: NttVector<U3> = NttVector::new(Array([const_ntt(3), const_ntt(3), const_ntt(3)]));
        assert_eq!((&v1 + &v2), v3);

        // Verify dot product
        assert_eq!((&v1 * &v2), const_ntt(6));
        assert_eq!((&v1 * &v3), const_ntt(9));
        assert_eq!((&v2 * &v3), const_ntt(18));
    }

    #[test]
    fn ntt_matrix() {
        // Verify matrix multiplication by a vector
        let rows = [
            NttVector::new(Array([const_ntt(1), const_ntt(2)])),
            NttVector::new(Array([const_ntt(3), const_ntt(4)])),
            NttVector::new(Array([const_ntt(5), const_ntt(6)])),
        ];
        let a: NttMatrix<U3, U2> = NttMatrix::from_fn(|i| rows[i].clone());
        let v_in: NttVector<U2> = NttVector::new(Array([const_ntt(1), const_ntt(2)]));
        let v_out: NttVector<U3> =
            NttVector::new(Array([const_ntt(5), const_ntt(11), const_ntt(17)]));
        assert_eq!(&a * &v_in, v_out);
    }
}
