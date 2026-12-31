---
title: Inbound rekey AEAD authentication and cleanup
description: Ciphertext ownership, tag rejection and caught unwind during IKE rekey responses.
status: verified-scoped
---

An initiator receives a CREATE_CHILD_SA response during Child or IKE rekey. Its peer-owned zeroizing scratch holds the encrypted packet while the selected AEAD authenticates it. A failed tag or provider unwind wipes that scratch and retains its capacity. A valid tag permits plaintext delivery to the IKE dispatcher. The prior Child or IKE SA remains usable after a rejected packet.

```mermaid
flowchart LR
    P["Inbound rekey response"] --> S["Peer-owned zeroizing scratch"]
    S --> A["AES-GCM GHASH or ChaCha20-Poly1305 MAC"]
    A --> T{"Tag valid?"}
    T -- "No or unwind" --> W["Wipe scratch; retain old SA"]
    T -- "Yes" --> D["Dispatch authenticated plaintext"]
    D --> R["Complete rekey"]
```

## Contracts

- Both AEAD implementations authenticate before releasing plaintext to the IKE dispatcher. The observation callbacks execute inside the live authenticator, immediately before finalization and tag comparison.
- The peer keeps its zeroizing scratch buffer across provider error and caught unwind. The authenticated nonfragment path transfers the buffer to dispatch.
- A rejected tag publishes no IKE action. A caught unwind permits semantic retry with the authentic packet; the old SA continues to carry ESP traffic.
- DeliveryQueue temporarily owns the preallocated action queue. Its destructor clears pending actions, wipes staged Child KEYMAT, and returns the original storage to the peer. Across both AEADs and both rekey types, retry after a caught inbound provider unwind reused that storage with zero observed allocator calls. [Queue rollback review](../reviews/e1b-delivery-queue-rollback.md)
- Debugger evidence pairs production ELFs with matching symbols and pins the loaded unwinder, C runtime, loader and Rust standard library.

## Verification

```sh
cargo fmt --all --check
cargo clippy --locked --offline --all-targets -- -D warnings
RUSTFLAGS=-Dwarnings cargo test --locked --offline --release
```

The [E1b review](../reviews/e1b-inbound-rekey-aead-open.md) records the exact isolated revision, native ARM64, x86-64 and qualified AVX-512 CI results, artifact identities, runtime pins, independent reviewer and residual findings. The fixture exercises AES-256-GCM and ChaCha20-Poly1305 with valid tags, bad tags and caught unwinds during both rekeys. The debugger checks live owner samples, a bounded retired stack interval and ABI-saved registers through `catch_unwind`.

## Residual scope

This result covers initiator exchange-36 responses and the observed fault points. Responder requests, other exchanges, shorter or transformed copies and other runtime builds need separate evidence. Provider-wide E1b and release remain on hold. Zensical rendering was unavailable in this workspace.

## Responder rekey requests

The responder fixture processes unfragmented requests and both the first and final SKF packets for Child and IKE rekey. It checks each AEAD on valid, tampered and interrupted authentication, requires exactly one response after authentic reassembly, and verifies bidirectional old-SA ESP during retry. The [scoped native review](../reviews/e1b-responder-fragment-open.md) records the matching-symbol ARM64 and AVX-512 results and limitations.
