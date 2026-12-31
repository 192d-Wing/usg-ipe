use super::{
    ExpandedSigningKey, H, MlDsaParams, NttMatrix, NttVector, Seed, Vector, VerifyingKey, expand_a,
};
use crate::{
    B64, EncodedVerifyingKey,
    algebra::{BaseField, Elem, NttPolynomial, Polynomial},
    ntt::{ntt_inverse_into, ntt_vector_into},
    param::SamplingSize,
    sampling::expand_s_into,
};
use hybrid_array::typenum::Unsigned;
use module_lattice::Field;
use shake::digest::Update;
use zeroize::Zeroizing;

impl<P: MlDsaParams> ExpandedSigningKey<P> {
    /// Expand a seed in a scoped owner and borrow the key and encoded public key.
    #[inline(never)]
    pub fn with_seed<R>(
        seed: &Seed,
        use_key: impl FnOnce(&Self, &EncodedVerifyingKey<P>) -> R,
    ) -> R {
        let mut key = Self {
            rho: Default::default(),
            K: Default::default(),
            tr: Default::default(),
            s1: Vector::default(),
            s2: Vector::default(),
            t0: Vector::default(),
            s1_hat: NttVector::default(),
            s2_hat: NttVector::default(),
            t0_hat: NttVector::default(),
            A_hat: NttMatrix::from_fn(|_| NttVector::default()),
        };
        let public = key.populate(seed);
        use_key(&key, &public)
    }

    #[inline(never)]
    fn populate(&mut self, seed: &Seed) -> EncodedVerifyingKey<P> {
        // FIPS 204 Algorithm 6. Each secret is initialized in its owner.
        {
            let mut rhop = Zeroizing::new(B64::default());
            {
                let mut hash = H::default();
                let sponge = hash.updatable();
                sponge.update(seed);
                sponge.update(&[P::K::U8, P::L::U8]);
                hash.squeeze(&mut self.rho)
                    .squeeze(&mut rhop[..])
                    .squeeze(&mut self.K);
            }
            expand_s_into(&rhop, P::Eta::ETA, 0, &mut self.s1);
            expand_s_into(&rhop, P::Eta::ETA, P::L::USIZE, &mut self.s2);
        }
        self.A_hat = expand_a(&self.rho);
        ntt_vector_into(&self.s1, &mut self.s1_hat);
        ntt_vector_into(&self.s2, &mut self.s2_hat);

        let mut t1 = Vector::default();
        self.round_public_key(&mut t1);
        ntt_vector_into(&self.t0, &mut self.t0_hat);
        let public = VerifyingKey::<P>::encode_internal(&self.rho, &t1);
        H::default().absorb(&public).squeeze(&mut self.tr);
        public
    }

    #[inline(never)]
    fn round_public_key(&mut self, t1: &mut Vector<P::K>) {
        let mut product = Zeroizing::new(NttPolynomial::default());
        let mut inverse = Zeroizing::new(Polynomial::default());
        for (row, ((hi, lo), s2)) in
            t1.0.iter_mut()
                .zip(&mut self.t0.0)
                .zip(&self.s2.0)
                .enumerate()
        {
            self.A_hat
                .multiply_row_into(row, &self.s1_hat, &mut product);
            ntt_inverse_into(&product, &mut inverse);
            round_row(&inverse, s2, hi, lo);
        }
    }
}

// Borrow each coefficient from the guarded row to avoid staging it separately.
#[inline(never)]
fn round_row(row: &Polynomial, s2: &Polynomial, hi: &mut Polynomial, lo: &mut Polynomial) {
    for (((hi, lo), coefficient), s2) in hi.0.iter_mut().zip(&mut lo.0).zip(&row.0).zip(&s2.0) {
        // Both addends are canonical. The subtraction is at worst -q.
        let sum_minus_q = (coefficient.0 + s2.0).wrapping_sub(BaseField::Q);
        let sum = add_modulus_if_negative(sum_minus_q);
        // FIPS 204 Power2Round with d = 13. The bias keeps the tie at +4096.
        let high = (sum + 4095) >> 13;
        let low = sum.wrapping_sub(high << 13);
        *hi = Elem::new(high);
        *lo = Elem::new(add_modulus_if_negative(low));
    }
}

#[inline(always)]
fn add_modulus_if_negative(lane: u32) -> u32 {
    lane.wrapping_add(BaseField::Q & 0u32.wrapping_sub(lane >> 31))
}
