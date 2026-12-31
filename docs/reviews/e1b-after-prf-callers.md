# Next E1b gate after HMAC and PRF+ caller review

**Release HOLD.** This prioritization uses the clean CI candidate `02131ee744a41fa6fabd98e89e52296e2920a5d2`, tree `ca8399bc19a60b26bcff61e68797f167cc3c726e`. The candidate used Rust 1.100.0 and matching-symbol native ARM64 and x86-64 Linux builds, with qualified AVX-512 execution. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52887017762)

| Gate | Disposition |
| --- | --- |
| HMAC-SHA-384/512 and PRF+ callers | Scoped PASS from independent automated reviewer `prf_review`. [Caller audit](e1b-hmac-prf-callers-candidate.md) |
| ML-KEM-768/1024 callers | BLOCKED on candidate-specific erasure evidence from the provider entry points through the parent key and shared-secret workspaces. Prior arithmetic and SHA3-512 G reviews cover their named scopes. [Candidate matrix](e1b-candidate-reconciliation.md) · [Arithmetic review](e1b-ml-kem-arithmetic.md) · [G finalization review](e1b-ml-kem-g-finalization.md) |
| Provider-wide E1b | BLOCKED on the remaining caller and backend coverage. |

Prioritize the ML-KEM caller row because these paths handle decapsulation seeds, reconstructed private keys, encapsulation randomness and shared secrets during negotiation and rekey. Start at `RustCrypto::initiate_into`, `respond_into` and `finish_into`. Trace seed expansion, encryption and decryption scratch, implicit rejection and the handoff to caller-owned shared-secret storage for both parameter sets. Include valid ciphertext, correctly sized invalid ciphertext that takes FIPS 203 implicit rejection, and malformed input that the public API rejects before decapsulation.

The crypto and CI owners should compare prior reviewed code and unwind tables with the candidate ELFs first. For uncovered paths, verify stack, register and original-owner erasure on return and applicable synchronous unwind on native ARM64 and qualified AVX-512. Rerun the existing ACVP ML-KEM known answers and allocation checks, and obtain independent review. This addresses the original E1 key destruction requirement and selected SC-12, SA-11 and SR-4 engineering evidence. [Initial review](secure-engineering-v3.md)

This note records inspection of source, revision and existing evidence. It establishes an evidence gap with no new confirmed spill, execution or independent verdict.
