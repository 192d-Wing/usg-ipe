---
title: Transitive rekey unwind erasure
description: HMAC and AEAD secret ownership across the linked Linux unwinder.
status: verified-scoped
---

The reference host derives Child and IKE successor keys through the shared HMAC provider. On 64-bit Linux zeroize builds, the block buffer copies keyed input through a frameless byte leaf. Its x86 path avoids vector loads; its ARM64 path clears its byte work register. This prevents the observed x86 HMAC input from reaching the unwinder's saved state in the tested fault paths.

```mermaid
flowchart LR
    K["Owned hybrid KEX inputs"] --> P["PRF+ caller"]
    P --> H["Live HMAC owner"]
    H --> B["Block buffer byte-copy leaf"]
    B --> U["Caught provider unwind"]
    H -. "Drop" .-> Z["Erase original owner"]
    U --> C["Inspect retired stack and saved registers"]
    Z --> C
    P --> A["IKE DELETE AEAD seal"]
    A --> U
```

## Contracts

- The hardened copy leaf is selected only for 64-bit x86-64 and ARM64 Linux with zeroization enabled. It accepts a checked initialized source and writable nonoverlapping destination. Length and target dispatch are public.
- HMAC and AEAD fault callbacks observe addresses and sizes of live owners. They do not disclose secret bytes or alter normal cryptographic behavior.
- The reference host catches each synthetic unwind, checks rollback, old-SA ESP traffic, no stale retransmits, and allocation-free successful negotiation and both rekeys.
- The package has paired production ELF and debug symbols. The verifier checks the loaded libgcc, libc and loader GNU build IDs and the full SHA-256 of the loaded Rust standard library.

## Verification

```sh
cargo fmt --all --check
cargo clippy --locked --offline --all-targets -- -D warnings
RUSTFLAGS=-Dwarnings cargo test --locked --offline --release
bash ci/package-linux-x86_64.sh evidence/e1b x86_64-unknown-linux-gnu
cd evidence/e1b
sha256sum --check SHA256SUMS
LD_LIBRARY_PATH="$PWD" gdb -nx -batch -x transitive-unwind-check.py --args ./host-keymat-check transitive-unwind
```

Run the packaging and debugger commands on native ARM64 with `aarch64-unknown-linux-gnu` as well. The [independent E1b review](../reviews/e1b-transitive-rekey-unwind.md) records the exact native CI revision, artifact identities, runtime pins and AVX-512 result.

## Residual scope

The evidence covers sampled owner bytes, a bounded stack window and ABI-saved state for the tested faults on the pinned runtimes. Other runtime builds, unobserved unwinder frames, transformed fragments and provider-wide E1b remain open. Zensical rendering was unavailable in this workspace.
