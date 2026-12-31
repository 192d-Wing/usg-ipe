#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/meta/master/logo.svg"
)]

#[cfg(feature = "alloc")]
extern crate alloc;

/// Linear algebra with degree-256 polynomials over a prime-order field, vectors of such
/// polynomials, and NTT polynomials / vectors.
mod algebra;

/// Packing of polynomials into coefficients with a specified number of bits.
mod encoding;
pub use encoding::{byte_decode_into, byte_encode_into};

/// Fixed-width coefficients and their packed polynomial and vector encodings.
mod fixed_width;

/// Support for optional heap offload gated on the `alloc` feature.
mod maybe_box;

/// Register-clearing ML-DSA-65/-87 hint operations for the Linux provider.
#[cfg(all(
    feature = "zeroize",
    target_os = "linux",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_abi = "softfloat"))
    ),
))]
#[allow(
    unsafe_code,
    reason = "audited branchless hint leaves with explicit register clearing"
)]
pub mod ml_dsa_hint;

/// Borrowed, register-clearing polynomial operations for the Linux ML-DSA provider.
#[cfg(all(
    feature = "zeroize",
    target_os = "linux",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", not(target_abi = "softfloat"))
    )
))]
#[allow(
    unsafe_code,
    reason = "fixed-width arithmetic leaves with explicit register erasure"
)]
pub mod ml_dsa_arithmetic;

pub mod montgomery;

pub mod ntt;

/// Integer truncation support.
mod truncate;

pub use algebra::{
    Elem, Field, FullySplitNtt, MultiplyNtt, NttMatrix, NttPolynomial, NttVector, Polynomial,
    Vector,
};
pub use encoding::{
    ArraySize, DecodedValue, Encode, EncodedPolynomial, EncodedPolynomialSize, EncodedVector,
    EncodedVectorSize, EncodingSize, VectorEncodingSize, byte_decode, byte_encode,
};
pub use fixed_width::{
    FixedWidthInt, FixedWidthPolynomial, FixedWidthSize, FixedWidthVector, decode_fixed_width,
    encode_fixed_width, encode_fixed_width_into,
};
pub use maybe_box::MaybeBox;
pub use truncate::Truncate;

pub use ctutils;
