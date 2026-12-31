---
title: ML-DSA hint erasure
description: Ownership, branchless execution, and unwind boundaries for ML-DSA-65 and ML-DSA-87 on Linux.
status: verified
---

The hint phase updates one coefficient at a time. The Linux targets share a fixed ABI that borrows canonical coefficients and uses the original zeroizing owners. The ML-DSA crate retains its unsafe-code prohibition, and the architecture-specific leaves live in the existing module-lattice provider.

```mermaid
flowchart TD
    A["Borrow r and ct0 coefficient rows"] --> B["Branchless hint and norm update"]
    B --> C["Hint bit in signing attempt"]
    B --> D["Guarded weight and norm flag"]
    D --> E["Branchless finalizer"]
    E --> F["Acceptance bit"]
    E --> G["Cleared weight and flag"]
    D -. "Rust caller unwind" .-> H["Zeroizing destructors"]
    H --> G
```

## Contracts

- The update receives canonical field coefficients for the ML-DSA-65/-87 rounding widths. It writes the hint and updates the original weight and bound in place.
- Each leaf clears private working registers and sets arithmetic flags from equal operands before returning. The finalizer erases the two original guards and returns only the acceptance bit.
- The Rust owner covers the interval between leaf calls. Applicable unwind landing pads erase both guards. The raw leaves have no synchronous unwind edge.
- Other targets or parameter sets use the existing generic path.

## Verification

```sh
cargo fmt --all --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline --release
bash ci/package-linux-x86_64.sh evidence/e1b x86_64-unknown-linux-gnu
# On native ARM64 use aarch64-unknown-linux-gnu for the target above.
cd evidence/e1b
sha256sum --check SHA256SUMS
mapfile -t hint_offsets < ml-dsa-hint-offsets.txt
LD_LIBRARY_PATH="$PWD" ./ml-dsa-hint-check ./libusg_ipe.so "${hint_offsets[@]}"
```

The package includes `signing-leaf-audit.txt` with the emitted instruction checks. The linked probe exercises both input positions, register and flag erasure, and the finalizer's original owners. [Evidence and native run](../reviews/e1b-ml-dsa-hint-registers.md)

## Residual scope

The independent approval covers normal leaf returns and applicable synchronous Rust caller unwind. Asynchronous unwinding through a stopped leaf and provider-wide erasure remain open.

This page was checked as Markdown source. Zensical rendering is unverified in this workspace.
