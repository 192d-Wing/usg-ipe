//! Algorithms 7 and 8 on as many SHAKE instances as the Keccak backend permutes at once.

use super::{
    Elem, NttMatrix, NttPolynomial, Polynomial, SHAKE128_BLOCK_SIZE, Vector, rej_uniform,
    sample_ntt, sample_poly_cbd_into,
};
use crate::{
    B32,
    crypto::{PrfOutput, XOF, prf_into},
    param::CbdSamplingSize,
};
use array::{Array, ArraySize};
use keccak::{Backend, BackendClosure, Keccak, ParFn1600, ParState1600};

#[cfg(test)]
use super::sample_poly_cbd;
#[cfg(test)]
use crate::crypto::PRF;

const SHAKE256_BLOCK_SIZE: usize = 136;

/// SHAKE instances after their input, with blocks of `RATE` bytes.
struct Shake<B: Backend, const RATE: usize> {
    states: ParState1600<B>,
    permute: ParFn1600<B>,
}

#[cfg(feature = "zeroize")]
impl<B: Backend, const RATE: usize> Drop for Shake<B, RATE> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.states.zeroize();
    }
}

impl<B: Backend, const RATE: usize> Shake<B, RATE> {
    fn empty() -> Self {
        Self {
            states: Array::default(),
            permute: B::get_par_f1600(),
        }
    }

    /// Absorb one message into each of the original states.
    fn absorb<const N: usize>(&mut self, messages: &Array<[u8; N], B::ParSize1600>) {
        const { assert!(N < RATE && RATE <= 200 && RATE.is_multiple_of(8)) };
        for (state, message) in self.states.iter_mut().zip(messages) {
            for (index, &byte) in message.iter().enumerate() {
                state[index / 8] ^= u64::from(byte) << (8 * (index % 8));
            }
            state[N / 8] ^= 0x1f_u64 << (8 * (N % 8));
            state[RATE / 8 - 1] ^= 1 << 63;
        }
    }

    fn squeeze_block_into(&mut self, out: &mut Array<[u8; RATE], B::ParSize1600>) {
        (self.permute)(&mut self.states);
        for (block, state) in out.iter_mut().zip(&self.states) {
            for (word, lane) in block.chunks_exact_mut(8).zip(state) {
                word.copy_from_slice(&lane.to_le_bytes());
            }
        }
    }

    // Only public matrix expansion uses this convenience form.
    fn squeeze_block(&mut self) -> Array<[u8; RATE], B::ParSize1600> {
        let mut result = Array::from_fn(|_| [0; RATE]);
        self.squeeze_block_into(&mut result);
        result
    }
}

/// Algorithm 7 for every entry of the matrix.
pub(super) fn matrix_sample_ntt<K: ArraySize>(rho: &B32, transpose: bool) -> NttMatrix<K> {
    struct Expand<'a, K: ArraySize> {
        rho: &'a B32,
        transpose: bool,
        matrix: &'a mut NttMatrix<K>,
    }

    impl<K: ArraySize> BackendClosure for Expand<'_, K> {
        fn call_once<B: Backend>(self) {
            let transpose = self.transpose;
            let mut entries = self.matrix.0.iter_mut().zip(0u8..).flat_map(|(row, i)| {
                let indexed = row.0.iter_mut().zip(0u8..);
                indexed.map(move |(entry, j)| (entry, if transpose { [i, j] } else { [j, i] }))
            });

            loop {
                let mut batch: Array<_, B::ParSize1600> = Array::from_fn(|_| entries.next());
                match batch.as_mut_slice() {
                    [] | [None, ..] => break,
                    [Some((entry, [j, i]))] | [Some((entry, [j, i])), None, ..] => {
                        **entry = sample_ntt(&mut XOF(self.rho, *j, *i));
                    }
                    _ => sample_ntt_batch::<B>(self.rho, &mut batch),
                }
            }
        }
    }

    let mut matrix = NttMatrix::<K>::default();
    Keccak::new().with_backend(Expand {
        rho,
        transpose,
        matrix: &mut matrix,
    });
    matrix
}

/// Algorithm 7 for one entry per SHAKE128 instance.
///
/// The XOF input is the public seed `rho`, so the data-dependent loop does not leak secrets.
fn sample_ntt_batch<B: Backend>(
    rho: &B32,
    batch: &mut Array<Option<(&mut NttPolynomial, [u8; 2])>, B::ParSize1600>,
) {
    let messages = Array::from_fn(|lane| {
        let mut message = [0u8; 34];
        message[..32].copy_from_slice(rho);
        if let Some((_, indices)) = &batch[lane] {
            message[32..].copy_from_slice(indices);
        }
        message
    });
    let mut xof = Shake::<B, SHAKE128_BLOCK_SIZE>::empty();
    xof.absorb(&messages);

    let mut bytes: Array<[u8; 3 * SHAKE128_BLOCK_SIZE], B::ParSize1600> =
        Array::from_fn(|_| [0; 3 * SHAKE128_BLOCK_SIZE]);
    for index in 0..3 {
        for (bytes, block) in bytes.iter_mut().zip(xof.squeeze_block()) {
            bytes[index * SHAKE128_BLOCK_SIZE..][..SHAKE128_BLOCK_SIZE].copy_from_slice(&block);
        }
    }

    let mut coeffs: Array<[Elem; 256], B::ParSize1600> = Array::from_fn(|_| [Elem::new(0); 256]);
    let mut counts: Array<usize, B::ParSize1600> = Array::from_fn(|lane| {
        if batch[lane].is_some() {
            rej_uniform(&mut coeffs[lane], 0, &bytes[lane])
        } else {
            256
        }
    });

    while counts.iter().any(|n| *n < 256) {
        let blocks = xof.squeeze_block();
        for ((coeffs, n), block) in coeffs.iter_mut().zip(&mut counts).zip(&blocks) {
            *n = rej_uniform(coeffs, *n, block);
        }
    }

    for (lane, coeffs) in batch.iter_mut().zip(coeffs) {
        if let Some((entry, _)) = lane {
            **entry = NttPolynomial::new(coeffs.into());
        }
    }
}

/// Algorithm 8 for every polynomial of a vector.
pub(super) fn sample_poly_vec_cbd_into<Eta, K>(sigma: &B32, start_n: u8, vector: &mut Vector<K>)
where
    Eta: CbdSamplingSize,
    K: ArraySize,
{
    struct Sample<'a, Eta, K: ArraySize> {
        sigma: &'a B32,
        start_n: u8,
        vector: &'a mut Vector<K>,
        eta: core::marker::PhantomData<Eta>,
    }

    impl<Eta: CbdSamplingSize, K: ArraySize> BackendClosure for Sample<'_, Eta, K> {
        fn call_once<B: Backend>(self) {
            let mut entries = self.vector.0.iter_mut().zip(self.start_n..);

            loop {
                let mut batch: Array<_, B::ParSize1600> = Array::from_fn(|_| entries.next());
                match batch.as_mut_slice() {
                    [] | [None, ..] => break,
                    [Some((entry, n))] | [Some((entry, n)), None, ..] => {
                        let mut output = wipe_on_drop!(PrfOutput::<Eta>::default());
                        prf_into::<Eta>(self.sigma, *n, &mut output);
                        sample_poly_cbd_into::<Eta>(&output, entry);
                    }
                    _ => sample_poly_cbd_batch::<Eta, B>(self.sigma, &mut batch),
                }
            }
        }
    }

    Keccak::new().with_backend(Sample::<Eta, K> {
        sigma,
        start_n,
        vector,
        eta: core::marker::PhantomData,
    });
}

#[cfg(test)]
fn sample_poly_vec_cbd<Eta: CbdSamplingSize, K: ArraySize>(sigma: &B32, start_n: u8) -> Vector<K> {
    let mut vector = Vector::default();
    sample_poly_vec_cbd_into::<Eta, K>(sigma, start_n, &mut vector);
    vector
}

/// Algorithm 8 for one polynomial per SHAKE256 instance.
fn sample_poly_cbd_batch<Eta: CbdSamplingSize, B: Backend>(
    sigma: &B32,
    batch: &mut Array<Option<(&mut Polynomial, u8)>, B::ParSize1600>,
) {
    let mut messages = wipe_on_drop!(Array::<[u8; 33], B::ParSize1600>::from_fn(|_| [0; 33]));
    for (message, entry) in messages.iter_mut().zip(batch.iter()) {
        message[..32].copy_from_slice(sigma);
        if let Some((_, n)) = entry {
            message[32] = *n;
        }
    }
    let mut prf = Shake::<B, SHAKE256_BLOCK_SIZE>::empty();
    prf.absorb(&messages);

    let mut outputs = wipe_on_drop!(Array::<PrfOutput<Eta>, B::ParSize1600>::default());
    let mut blocks = wipe_on_drop!(Array::from_fn(|_| [0u8; SHAKE256_BLOCK_SIZE]));
    for index in 0..(64 * Eta::USIZE).div_ceil(SHAKE256_BLOCK_SIZE) {
        prf.squeeze_block_into(&mut blocks);
        for (output, block) in outputs.iter_mut().zip(blocks.iter()) {
            if let Some(chunk) = output.chunks_mut(SHAKE256_BLOCK_SIZE).nth(index) {
                let len = chunk.len();
                chunk.copy_from_slice(&block[..len]);
            }
        }
    }

    for (lane, output) in batch.iter_mut().zip(outputs.iter()) {
        if let Some((entry, _)) = lane {
            sample_poly_cbd_into::<Eta>(output, entry);
        }
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, reason = "tests")]
#[allow(clippy::integer_division_remainder_used, reason = "test inputs")]
mod tests {
    use super::*;
    use array::typenum::{U2, U3, U4, Unsigned};
    use sha3::digest::XofReader;

    fn seed(n: u16) -> B32 {
        let mut seed = B32::default();
        seed[..2].copy_from_slice(&n.to_le_bytes());
        seed
    }

    /// The number of lanes to fill: all of them, or all but the last.
    fn filled<B: Backend>(n: u16) -> usize {
        let lanes = <B::ParSize1600 as Unsigned>::USIZE;
        if n.is_multiple_of(2) {
            lanes
        } else {
            (lanes - 1).max(1)
        }
    }

    struct SampleNttBatch;

    impl BackendClosure for SampleNttBatch {
        fn call_once<B: Backend>(self) {
            let mut needed_extra_blocks = 0;
            for n in 0..1000 {
                let rho = seed(n);
                let filled = filled::<B>(n);

                let mut outputs: Array<NttPolynomial, B::ParSize1600> = Array::default();
                {
                    let mut slots = outputs.iter_mut().zip(0u8..);
                    let mut batch = Array::from_fn(|_| {
                        let slot = slots.next().filter(|(_, j)| usize::from(*j) < filled);
                        slot.map(|(entry, j)| (entry, [j, 7]))
                    });
                    sample_ntt_batch::<B>(&rho, &mut batch);
                }

                for (output, j) in outputs.iter().zip(0u8..) {
                    if usize::from(j) < filled {
                        assert_eq!(*output, sample_ntt(&mut XOF(&rho, j, 7)));

                        let mut bytes = [0u8; 3 * SHAKE128_BLOCK_SIZE];
                        XOF(&rho, j, 7).read(&mut bytes);
                        if rej_uniform(&mut [Elem::new(0); 256], 0, &bytes) < 256 {
                            needed_extra_blocks += 1;
                        }
                    } else {
                        assert_eq!(*output, NttPolynomial::default());
                    }
                }
            }

            assert!(needed_extra_blocks > 0);
        }
    }

    #[test]
    fn sample_ntt_batch_matches_single_instances() {
        Keccak::new().with_backend(SampleNttBatch);
    }

    struct SamplePolyCbdBatch;

    impl BackendClosure for SamplePolyCbdBatch {
        fn call_once<B: Backend>(self) {
            fn check<Eta: CbdSamplingSize, B: Backend>() {
                for n in 0..100 {
                    let sigma = seed(n);
                    let filled = filled::<B>(n);

                    let mut outputs: Array<Polynomial, B::ParSize1600> = Array::default();
                    {
                        let mut slots = outputs.iter_mut().zip(3u8..);
                        let mut batch =
                            Array::from_fn(|lane| slots.next().filter(|_| lane < filled));
                        sample_poly_cbd_batch::<Eta, B>(&sigma, &mut batch);
                    }

                    for (lane, (output, counter)) in outputs.iter().zip(3u8..).enumerate() {
                        if lane < filled {
                            let expected = sample_poly_cbd::<Eta>(&PRF::<Eta>(&sigma, counter));
                            assert_eq!(*output, expected);
                        } else {
                            assert_eq!(*output, Polynomial::default());
                        }
                    }
                }
            }

            check::<U2, B>();
            check::<U3, B>();
        }
    }

    #[test]
    fn sample_poly_cbd_batch_matches_single_instances() {
        Keccak::new().with_backend(SamplePolyCbdBatch);
    }

    #[test]
    fn matrix_sample_ntt_matches_single_instances() {
        fn check<K: ArraySize>() {
            for n in 0..20 {
                let rho = seed(n);
                for transpose in [false, true] {
                    let matrix = matrix_sample_ntt::<K>(&rho, transpose);
                    for (i, row) in matrix.0.iter().enumerate() {
                        for (j, entry) in row.0.iter().enumerate() {
                            let (i, j) = if transpose { (j, i) } else { (i, j) };
                            assert_eq!(*entry, sample_ntt(&mut XOF(&rho, j as u8, i as u8)));
                        }
                    }
                }
            }
        }

        check::<U2>();
        check::<U3>();
        check::<U4>();
    }

    #[test]
    fn sample_poly_vec_cbd_matches_single_instances() {
        fn check<Eta: CbdSamplingSize, K: ArraySize>() {
            for n in 0..20 {
                let sigma = seed(n);
                let vector = sample_poly_vec_cbd::<Eta, K>(&sigma, 5);
                for (entry, counter) in vector.0.iter().zip(5u8..) {
                    assert_eq!(*entry, sample_poly_cbd::<Eta>(&PRF::<Eta>(&sigma, counter)));
                }
            }
        }

        check::<U3, U2>();
        check::<U2, U2>();
        check::<U2, U3>();
        check::<U2, U4>();
    }
}
