---
title: ML-KEM SHA3-512 G erasure
description: Single-block SHA3-512 hashing and direct split output for Linux ML-KEM.
status: verified
---

The Linux ML-KEM production path puts the padded SHA3-512 rate block in one zeroizing state. The existing Keccak backend permutes that state by reference. A scalar leaf writes the two 32-byte halves into their original destinations, and Rust erases the state owner.

```mermaid
flowchart LR
    I["Borrowed 32-byte secret and public tail"] --> A["Padded absorb leaf"]
    A --> S["Zeroizing Keccak state"]
    S --> P["Borrowed Keccak permutation"]
    P --> E["Direct split leaf"]
    E --> O1["First 32-byte owner"]
    E --> O2["Second 32-byte owner"]
    S -. "Applicable Rust unwind" .-> W["Erase the original state"]
    E --> W
```

## Contracts

- The hardened path applies to little-endian LP64 x86-64 and ARM64 Linux with zeroization enabled.
- The first input is exactly 32 bytes. The second is one ML-KEM parameter byte or a 32-byte hash. SHA3-512 absorbs a single padded 72-byte rate block.
- The two native copy leaves clear all data-bearing general-purpose registers and flags. Their memory ranges are fixed by the sizes of the typed operands and the public tail length. They are stackless and have no synchronous Rust unwind edge.
- The Keccak backend operates through a mutable borrow. The state guard is installed before absorption and erases the original state on normal return and applicable Rust unwind.
- Output ownership stays with the individual key generation, encapsulation and decapsulation callers.

## Verification

```sh
cargo fmt --all --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --release
bash ci/package-linux-x86_64.sh evidence/e1b x86_64-unknown-linux-gnu
# Use aarch64-unknown-linux-gnu on native ARM64.
cd evidence/e1b
sha256sum --check SHA256SUMS
mapfile -t g_offsets < ml-kem-g-offsets.txt
LD_LIBRARY_PATH="$PWD" ./keccak-leaf-check ./libusg_ipe.so "$(cat keccak-leaf-offset.txt)" "${g_offsets[@]}"
```

The arithmetic inputs, padding bytes, both output halves and register samples are checked using the packaged native leaves. The [independent review](../reviews/e1b-ml-kem-g-finalization.md) records exact artifact identities and matching unwind evidence.

## Residual scope

Provider-wide E1b, statistical timing and asynchronous operating-system register snapshots remain outside this verification. Zensical rendering was unavailable in the workspace.
