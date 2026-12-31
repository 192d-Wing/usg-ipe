# Next E1b gate after AES-256-GCM caller review

**Release HOLD.** This evidence check uses candidate `3b5d8f9a9178537d2bc06a7138b2cdc8eb4e2745`, tree `0dab0a1c0ebce100fcba4282313b8a7557017c7e`, and the Rust 1.100.0 native ARM64 and qualified AVX-512 Linux assurance profile. No new build or independent assessment was performed.

| Gate | Disposition |
| --- | --- |
| AES-256-GCM packet and caller erasure | Scoped PASS from independent automated reviewer `prf_review` for hardware and forced software AES, portable GHASH, and the linked IKE and ESP callers. [Caller audit](e1b-aes-gcm-callers-candidate.md) |
| P-384 and X25519 key exchange callers | BLOCKED on current candidate evidence for caller-owned scalars, temporary private keys and shared-result workspaces. The older curve workspace approval covers named paths on its matching ELFs. [Candidate matrix](e1b-candidate-reconciliation.md) · [Earlier curve review](e1b-linux-curve-workspaces.md) |
| Provider-wide E1b | BLOCKED pending reconciliation of remaining caller, backend and host evidence. |

Prioritize the P-384 and X25519 caller paths because both handle ephemeral private keys and shared secrets during negotiation and rekey. Start at `RustCrypto::initiate_into`, `respond_into` and `finish_into`. Match the earlier field and workspace evidence to the linked code and unwind tables on `3b5d8f9`. Trace scalar generation, responder temporary key ownership, and shared-result delivery through normal return, malformed P-384 point rejection, X25519 low-order or all-zero rejection, and applicable synchronous unwind. Use linked agreement, known answers and the existing field stack and register probes, with focused caller evidence where the older approval cannot carry forward. Obtain independent review on the matching-symbol ARM64 and AVX-512 packages. [Provider source](../../src/crypto.rs) · [Earlier curve review](e1b-linux-curve-workspaces.md)

This is missing evidence under the original E1 destruction requirement and selected SC-12, SC-13, SA-11 and SR-4 controls. This check identified no new spill. [Initial review](secure-engineering-v3.md)
