---
title: Secret erasure in the Linux reference provider
description: Secret ownership, cleanup boundaries and native E1b evidence
status: verified-scoped
---

```mermaid
flowchart LR
    H["Reference host applies process controls"] --> I["IKE owns negotiated secrets"]
    I --> P["Provider borrows keys and owns primitive scratch"]
    I --> C["Borrowed delivery or owned queued KEYMAT"]
    C --> S["Original directional SAD slots"]
    P --> Z["Scoped scratch and register cleanup"]
    S --> R["Rollback, retirement or teardown wipes slots"]
```

The Linux reference host sets and verifies process controls before acquiring keys. Provider operations and IKE and ESP workspaces borrow initialized secret owners. The borrowed Child SA path lends KEYMAT only during the callback. The owned path carries a zeroizing allocation and wipes it when consumed or discarded. Both write directional keys into the original SAD slots. Installation rollback and retirement clear those slots before reuse.

Fixed, call-free arithmetic leaves have no internal synchronous Rust unwind point. Surrounding fallible paths use guarded owners and linked cleanup landings. The production provider and host evidence includes default and forced software AES artifacts. Portable GHASH is selected separately in the synthetic CAVP process.

Run `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` on the candidate. Native assurance packages the provider and reference host with matching split symbols. Use the workflow inputs `arm64=true`, `avx512=true` and `host_context=true` for the reference profile, with `soft_aes=true` for the supplemental software build. The OS context probe requires a disposable GitHub-hosted Linux runner. [Independent matrix and run identities](../reviews/e1b-reconciliation-1ba44be.md)

Native tests witness selected fault boundaries. The linked inspection verifies additional applicable cleanup landings, including signing key construction. Actual service configuration, external collector retention, asynchronous observation and statistical timing require separate evidence. The recorded release decision is HOLD. Zensical rendering was unavailable in this workspace.
