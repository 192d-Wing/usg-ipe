---
title: Portable GHASH block erasure
description: Borrowed POLYVAL multiplication and native fallback verification
status: verified-scoped
---

```mermaid
flowchart LR
    A["AES-GCM block"] --> D{"CPU hash capability"}
    D -- available --> H["Hardware POLYVAL"]
    D -- unavailable --> P["Fixed 128-round scalar leaf"]
    P --> W["Store accumulator and clear working registers"]
    H --> T["Authenticator state"]
    W --> T
```

On little-endian Linux LP64 ARM64 and x86-64, the fallback leaf reads one block and one hash key by reference and updates the live accumulator. It uses no stack operands or calls and clears all secret-bearing registers before return. The only conditional jump is its public iteration counter. Callers own the accumulator and key until their last use.

Package the production ELF with `ci/package-linux-x86_64.sh`. In the package directory, run `LD_LIBRARY_PATH="$PWD" gdb -nx -batch -x portable-ghash-check.py --args ./linked-provider-check --portable-ghash-kat`. The debugger selects the real runtime branch only in the synthetic process and checks the leaf within the AES-256-GCM known answers and tag rejection tests. [Independent evidence and scope](../reviews/e1b-portable-ghash-erasure.md)

The sample covers the linked synchronous leaf and dispatch boundaries. Asynchronous register capture and provider-wide erasure remain separate. Zensical rendering was unavailable in this workspace.
