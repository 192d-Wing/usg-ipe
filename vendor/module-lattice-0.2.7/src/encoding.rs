use array::{
    Array, Flatten, Unflatten,
    typenum::{Gcd, Gcf, Prod, Quot, U0, U8, U32, U256, Unsigned},
};
use core::fmt::Debug;
use core::ops::{Div, Mul, Rem};

use super::algebra::{Elem, Field, NttPolynomial, NttVector, Polynomial, Vector};
use super::truncate::Truncate;

/// An array length with other useful properties
pub trait ArraySize: array::ArraySize + PartialEq + Debug {}

impl<T> ArraySize for T where T: array::ArraySize + PartialEq + Debug {}

/// An integer that can describe encoded polynomials.
pub trait EncodingSize: ArraySize {
    /// Size of an encoded polynomial.
    type EncodedPolynomialSize: ArraySize;
    /// Value step.
    type ValueStep: ArraySize;
    /// Byte step.
    type ByteStep: ArraySize;
}

type EncodingUnit<D> = Quot<Prod<D, U8>, Gcf<D, U8>>;

/// Size of an encoded polynomial.
pub type EncodedPolynomialSize<D> = <D as EncodingSize>::EncodedPolynomialSize;
/// Encoded polynomial.
pub type EncodedPolynomial<D> = Array<u8, EncodedPolynomialSize<D>>;

impl<D> EncodingSize for D
where
    D: ArraySize + Mul<U8> + Gcd<U8> + Mul<U32>,
    Prod<D, U32>: ArraySize,
    Prod<D, U8>: Div<Gcf<D, U8>>,
    EncodingUnit<D>: Div<D> + Div<U8>,
    Quot<EncodingUnit<D>, D>: ArraySize,
    Quot<EncodingUnit<D>, U8>: ArraySize,
{
    type EncodedPolynomialSize = Prod<D, U32>;
    type ValueStep = Quot<EncodingUnit<D>, D>;
    type ByteStep = Quot<EncodingUnit<D>, U8>;
}

/// Decoded value.
pub type DecodedValue<F> = Array<Elem<F>, U256>;

/// An integer that can describe encoded vectors.
pub trait VectorEncodingSize<K>: EncodingSize
where
    K: ArraySize,
{
    /// Size of an encoded vector.
    type EncodedVectorSize: ArraySize;

    /// Flatten encoded polynomial array into encoded vector.
    fn flatten(polys: Array<EncodedPolynomial<Self>, K>) -> EncodedVector<Self, K>;
    /// Unflatten encoded vector into encoded polynomial array.
    fn unflatten(vec: &EncodedVector<Self, K>) -> Array<&EncodedPolynomial<Self>, K>;
}

/// Size of an encoded vector.
pub type EncodedVectorSize<D, K> = <D as VectorEncodingSize<K>>::EncodedVectorSize;
/// Encoded vector.
pub type EncodedVector<D, K> = Array<u8, EncodedVectorSize<D, K>>;

impl<D, K> VectorEncodingSize<K> for D
where
    D: EncodingSize,
    K: ArraySize,
    D::EncodedPolynomialSize: Mul<K>,
    Prod<D::EncodedPolynomialSize, K>:
        ArraySize + Div<K, Output = D::EncodedPolynomialSize> + Rem<K, Output = U0>,
{
    type EncodedVectorSize = Prod<D::EncodedPolynomialSize, K>;

    fn flatten(polys: Array<EncodedPolynomial<Self>, K>) -> EncodedVector<Self, K> {
        polys.flatten()
    }

    fn unflatten(vec: &EncodedVector<Self, K>) -> Array<&EncodedPolynomial<Self>, K> {
        vec.unflatten()
    }
}

/// FIPS 203: Algorithm 5 `ByteEncode_d`.
/// FIPS 204: Algorithm 16 `SimpleBitPack`.
pub fn byte_encode<F: Field, D: EncodingSize>(vals: &DecodedValue<F>) -> EncodedPolynomial<D> {
    pack::<D, _>(vals, |x| x.0.into())
}

fn packing_bytes<D: EncodingSize>() -> usize {
    const {
        let bytes = D::ByteStep::USIZE;
        assert!(bytes <= size_of::<u128>(), "packing group exceeds u128");
        bytes
    }
}

pub(crate) fn pack<D: EncodingSize, T>(
    vals: &Array<T, U256>,
    value: impl Fn(&T) -> u128,
) -> EncodedPolynomial<D> {
    let mut bytes = EncodedPolynomial::<D>::default();
    pack_into::<D, T, false>(vals, value, &mut bytes);
    bytes
}

/// Encode polynomial coefficients into caller-owned storage.
///
/// # Panics
/// If the output length does not match the encoding.
#[inline(never)]
pub fn byte_encode_into<F: Field, D: EncodingSize>(vals: &DecodedValue<F>, out: &mut [u8]) {
    pack_into::<D, _, true>(vals, |x| x.0.into(), out);
}

pub(crate) fn pack_into<D: EncodingSize, T, const SENSITIVE: bool>(
    vals: &Array<T, U256>,
    value: impl Fn(&T) -> u128,
    out: &mut [u8],
) {
    assert_eq!(out.len(), D::EncodedPolynomialSize::USIZE);
    let (values, rest) = Array::<T, D::ValueStep>::slice_as_chunks(vals);
    let (bytes, tail) = Array::<u8, D::ByteStep>::slice_as_chunks_mut(out);
    assert!(rest.is_empty() && tail.is_empty());
    for (values, bytes) in values.iter().zip(bytes) {
        if SENSITIVE {
            pack_unit::<D, T>(values, &value, bytes);
        } else {
            pack_group::<D, T>(values, &value, bytes);
        }
    }
}

#[inline(never)]
fn pack_unit<D: EncodingSize, T>(
    values: &Array<T, D::ValueStep>,
    value: &impl Fn(&T) -> u128,
    bytes: &mut Array<u8, D::ByteStep>,
) {
    pack_group::<D, T>(values, value, bytes);
}

#[inline(always)]
fn pack_group<D: EncodingSize, T>(
    values: &Array<T, D::ValueStep>,
    value: &impl Fn(&T) -> u128,
    bytes: &mut Array<u8, D::ByteStep>,
) {
    let byte_step = packing_bytes::<D>();
    let mut packed = 0u128;
    for (index, coefficient) in values.iter().enumerate() {
        packed |= value(coefficient) << (D::USIZE * index);
    }
    for (index, byte) in bytes[..byte_step].iter_mut().enumerate() {
        *byte = Truncate::truncate(packed >> (8 * index));
    }
}

/// FIPS 203: Algorithm 6 `ByteDecode_d(F)`.
/// FIPS 204: Algorithm 18 `SimpleBitUnpack`
pub fn byte_decode<F: Field, D: EncodingSize>(bytes: &EncodedPolynomial<D>) -> DecodedValue<F> {
    unpack::<D, _>(bytes, |x| {
        let val = F::Int::truncate(x);
        // FIPS 203 ByteDecode_12 uses q = 3329. A 12-bit value is below 2q.
        Elem::new(if D::USIZE == 12 {
            F::small_reduce(val)
        } else {
            val
        })
    })
}

pub(crate) fn unpack<D: EncodingSize, T: Default>(
    bytes: &EncodedPolynomial<D>,
    from_bits: impl Fn(u128) -> T,
) -> Array<T, U256> {
    let mut vals = Array::<T, U256>::default();
    unpack_into::<D, T>(bytes, from_bits, &mut vals);
    vals
}

/// Decode packed coefficients directly into caller-owned storage.
pub fn byte_decode_into<F: Field, D: EncodingSize>(
    bytes: &EncodedPolynomial<D>,
    out: &mut DecodedValue<F>,
    from_bits: impl Fn(F::Int) -> Elem<F>,
) {
    unpack_into::<D, _>(bytes, |x| from_bits(F::Int::truncate(x)), out);
}

fn unpack_into<D: EncodingSize, T>(
    bytes: &EncodedPolynomial<D>,
    from_bits: impl Fn(u128) -> T,
    vals: &mut Array<T, U256>,
) {
    let val_step = D::ValueStep::USIZE;
    let byte_step = packing_bytes::<D>();
    let mask = 1u128.unbounded_shl(D::U32).wrapping_sub(1);

    for (values, bytes) in vals.chunks_mut(val_step).zip(bytes.chunks(byte_step)) {
        let mut packed = 0u128;
        for (index, byte) in bytes.iter().enumerate() {
            packed |= u128::from(*byte) << (8 * index);
        }
        for (index, value) in values.iter_mut().enumerate() {
            *value = from_bits((packed >> (D::USIZE * index)) & mask);
        }
    }
}

/// Encoding trait.
pub trait Encode<D: EncodingSize> {
    /// Size of the encoded object.
    type EncodedSize: ArraySize;
    /// Encode object.
    fn encode(&self) -> Array<u8, Self::EncodedSize>;
    /// Decode object.
    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self;
}

impl<F: Field, D: EncodingSize> Encode<D> for Polynomial<F> {
    type EncodedSize = D::EncodedPolynomialSize;

    fn encode(&self) -> Array<u8, Self::EncodedSize> {
        byte_encode::<F, D>(&self.0)
    }

    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self {
        Self(byte_decode::<F, D>(enc))
    }
}

impl<F, D, K> Encode<D> for Vector<F, K>
where
    F: Field,
    K: ArraySize,
    D: VectorEncodingSize<K>,
{
    type EncodedSize = D::EncodedVectorSize;

    fn encode(&self) -> Array<u8, Self::EncodedSize> {
        let polys = self.0.iter().map(|x| Encode::<D>::encode(x)).collect();
        <D as VectorEncodingSize<K>>::flatten(polys)
    }

    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self {
        let unfold = <D as VectorEncodingSize<K>>::unflatten(enc);
        Self(
            unfold
                .iter()
                .map(|&x| <Polynomial<F> as Encode<D>>::decode(x))
                .collect(),
        )
    }
}

impl<F: Field, D: EncodingSize> Encode<D> for NttPolynomial<F> {
    type EncodedSize = D::EncodedPolynomialSize;

    fn encode(&self) -> Array<u8, Self::EncodedSize> {
        byte_encode::<F, D>(&self.0)
    }

    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self {
        Self(byte_decode::<F, D>(enc))
    }
}

impl<F, D, K> Encode<D> for NttVector<F, K>
where
    F: Field,
    D: VectorEncodingSize<K>,
    K: ArraySize,
{
    type EncodedSize = D::EncodedVectorSize;

    fn encode(&self) -> Array<u8, Self::EncodedSize> {
        let polys = self.0.iter().map(|x| Encode::<D>::encode(x)).collect();
        <D as VectorEncodingSize<K>>::flatten(polys)
    }

    fn decode(enc: &Array<u8, Self::EncodedSize>) -> Self {
        let unfold = <D as VectorEncodingSize<K>>::unflatten(enc);
        Self(
            unfold
                .iter()
                .map(|&x| <NttPolynomial<F> as Encode<D>>::decode(x))
                .collect(),
        )
    }
}
