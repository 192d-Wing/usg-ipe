---
title: Linux P-384 and X25519 workspace erasure
description: Secret ownership, fixed field operations, and synchronous unwind cleanup on Linux x86-64 and ARM64.
status: verified
---

The Linux curve paths use a Rust-owned zeroizing workspace for projective points, affine inversion and multiplication scratch. P-384 uses complete point addition and a fixed double/add schedule with masked selection. X25519 uses the RFC 7748 ladder with fixed scalar clamping. Both retain the provider's existing public-key and shared-output contracts.

```mermaid
flowchart TD
    A["Validated public point and borrowed private scalar"] --> B["Fixed Rust curve schedule"]
    B --> C["Zeroizing coordinates and field scratch"]
    C <--> D["Call-free field arithmetic and masked selection"]
    C --> E["Affine conversion and direct byte export"]
    E --> F["Caller-owned output"]
    C --> G["Workspace erasure on normal return"]
    C -. "Applicable Rust unwind" .-> H["Original workspace erased by cleanup"]
    D --> I["Working registers and scratch erased before return"]
```

## Contracts

- Rust passes public indices and pointers to the fixed workspace. The native leaves load scalar bits and field values and retain no private working registers at normal leaf return.
- P-384 validates the scalar range and obtains public point validation before entering multiplication. The X25519 provider rejects all-zero results before committing the caller's output.
- The arithmetic leaf accepts in-place operands, clears its 14 scratch words, and restores all ABI-owned registers. x86-64 clears the retired save slots. ARM64 leaves use no stack.
- The Rust owner clears the original 3,840-byte coordinate buffer and 112-byte arithmetic scratch. Applicable synchronous Rust unwind has its own linked cleanup paths. Outbound shared-secret bytes have a separate guard.

## Verification

```sh
cargo fmt --all --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --release
bash ci/package-linux-x86_64.sh evidence/e1b x86_64-unknown-linux-gnu
# On native ARM64 use aarch64-unknown-linux-gnu.
cd evidence/e1b
sha256sum --check SHA256SUMS
LD_LIBRARY_PATH="$PWD" ./curve-leaf-check ./libusg_ipe.so "$(cat curve-leaf-offset.txt)"
```

See the [native evidence and independent re-review](../reviews/e1b-linux-curve-workspaces.md) for scope, exact ELF identities and unwind inspection.

## Residual scope

The verification covers the requested Linux curve paths and applicable synchronous Rust unwind. Asynchronous OS and register-snapshot erasure, throughput parity, and provider-wide release assurance remain outside this verification. The source was checked as Markdown. Zensical rendering remains unverified in this workspace.
