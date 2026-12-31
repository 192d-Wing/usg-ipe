# Next E1b gate after ChaCha20-Poly1305 caller review

**Release HOLD.** The clean CI candidate is `3b5d8f9a9178537d2bc06a7138b2cdc8eb4e2745`, tree `0dab0a1c0ebce100fcba4282313b8a7557017c7e`. Its Rust 1.100.0 production packages passed native ARM64 and x86-64 Linux CI, including qualified AVX-512 execution. This note records a source and evidence review. [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52893181085)

| Gate | Disposition |
| --- | --- |
| ChaCha20-Poly1305 packet and caller erasure | Scoped PASS from independent automated reviewer `prf_review`. [Caller audit](e1b-chacha-callers-candidate.md) |
| AES-256-GCM packet and caller erasure | BLOCKED on stitching the prior hardware AES, software AES, CTR and GHASH findings to the current provider and IKE/ESP paths. [Candidate matrix](e1b-candidate-reconciliation.md) |
| Provider-wide E1b | BLOCKED on the remaining evidence for reachable callers and backends. |

Prioritize AES-256-GCM on the current candidate. Start at `RustCrypto::seal_with_checkpoint` and `open_with_checkpoint`, and follow the IKE and ESP callers through the original key, nonce, CTR, GHASH and expected-tag owners. Compare the linked instructions, dispatch and unwind tables with the earlier approvals. Hardware AES, forced software AES and portable GHASH need distinct dispatch evidence. [Hardware AES and GHASH](e1b-hardware-aes-gcm.md) · [CTR counter state](e1b-gcm-counter-state.md) · [Portable GHASH](e1b-portable-ghash-erasure.md)

For any uncovered path, rerun AES-GCM CAVP and linked IKE/ESP checks on matching-symbol ARM64 and qualified AVX-512 Linux. Check seal and open, bad tags, partial tails and applicable synchronous unwind. Obtain independent review of cleanup at the provider and caller boundaries. This is an evidence gap under the original E1 destruction requirement and selected SC-12, SC-13, SA-11 and SR-4 engineering controls. No new spill or independent verdict was established in this planning check. [Initial review](secure-engineering-v3.md)
