---
title: ML-KEM arithmetic workspace erasure
description: Ownership and cleanup of private ML-KEM-768 and ML-KEM-1024 arithmetic on Linux ARM64 and x86-64.
status: verified
---

The ML-KEM PKE operations accumulate products in the original polynomial owner. Matrix callers borrow each destination row. Encryption adds noise and message bits in place and packs each ciphertext row into its final destination. For implicit rejection, decapsulation owns the candidate ciphertext before the first row is written.

```mermaid
flowchart LR
    S["Guarded private polynomials"] --> P["Base multiply-accumulate"]
    P --> V["Guarded matrix or dot-product owner"]
    V --> N["Guarded inverse, noise and message arithmetic"]
    N --> C["Direct ciphertext or message encoding"]
    C --> R["Guarded rejection candidate"]
    R --> K["Fixed-length key selection"]
    V -. "Rust unwind" .-> W["Original owner erasure"]
    R -. "Rust unwind" .-> W
```

## Contracts

- The Linux arithmetic leaves operate on initialized, canonical coefficients and fixed public loop bounds.
- The dot-product leaf reads two disjoint operand borrows and writes directly into the guarded accumulator. No prepared private operand vector is constructed.
- Arithmetic, message injection, packing and rejection selection clear their secret working registers on return. These leaves have no synchronous Rust unwind-producing calls.
- Ciphertext rows and scalar coefficients are packed into the final ciphertext owner. The constant-time comparison and key selection keep the equality mask within the leaf. The original guards cover applicable Rust unwind paths.

## Verification

```sh
cargo fmt --all --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --release
bash ci/package-linux-x86_64.sh evidence/e1b x86_64-unknown-linux-gnu
# Use aarch64-unknown-linux-gnu on native ARM64.
cd evidence/e1b
sha256sum --check SHA256SUMS
LD_LIBRARY_PATH="$PWD" ./ml-kem-arithmetic-check ./libusg_ipe.so "$(cat ml-kem-arithmetic-offset.txt)"
```

See the [native and independent evidence](../reviews/e1b-ml-kem-arithmetic.md) for artifact pairing, baseline findings, and the linked normal and unwind review.

## Residual scope

This evidence applies to the reviewed ML-KEM arithmetic and implicit-rejection candidate path. Provider-wide E1b, statistical timing, throughput and asynchronous OS context erasure remain separate. Zensical rendering was unavailable in the workspace.
