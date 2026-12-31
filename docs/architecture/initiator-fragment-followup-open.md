---
title: Inbound rekey replies and follow-up authentication
description: Fragment reassembly and provider cleanup at inbound rekey boundaries
status: verified-scoped
---

```mermaid
flowchart LR
    P["Inbound SK or SKF packet"] --> A["Authenticate in peer-owned scratch"]
    A --> T{"Authentication succeeds?"}
    T -- "Error or unwind" --> W["Wipe scratch and discard staged actions"]
    T -- "Valid SKF" --> F["Store verified fragment"]
    F -- "Complete" --> D["Dispatch authenticated plaintext"]
    T -- "Valid SK" --> D
    D --> S["Advance rekey or deliver the final action"]
```

A bad tag or an unwind inside authentication produces no action for the failed attempt. Previously authenticated fragments remain eligible for reassembly. An authentic retry can resume using the original SA. A rekey response becomes eligible for dispatch only when all required fragments are authenticated and assembled.

Run `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. Native CI runs the pinned runtime debugger with matching production ELF symbols. The [review evidence](../reviews/e1b-initiator-fragment-followup-open.md) records the tested paths and the bounds of the erasure observations. Zensical rendering was unavailable in this workspace.


## Fragmented follow-up exchanges

First and final SKF packets of both inbound follow-up rounds are exercised in both roles with ML-KEM-1024 and ML-KEM-768 shares. The new [independent native review](../reviews/e1b-fragmented-followup-open.md) records the exact ARM64 and qualified AVX-512 artifacts, the tag and unwind outcomes, and the bounded erasure observation.
