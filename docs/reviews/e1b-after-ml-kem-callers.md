# Next E1b gate after ML-KEM caller review

**Release HOLD.** This planning snapshot is `6faa1afd73e53231ebc944ccccb3657044e7b610`, tree `eb2eb9e665023599b81499e6b5ce74d8133e09e8`. Native ARM64, x86-64 and qualified AVX-512 Linux CI passed. Independent automated review closed the scoped ML-KEM caller unwind finding. [ML-KEM caller audit](e1b-ml-kem-callers-candidate.md) · [Native run](https://github.com/1456055067/usg-ipe/actions/runs/52888938665)

| Gate | Disposition |
| --- | --- |
| ML-KEM-768/1024 caller erasure | Scoped PASS on `6faa1af`. |
| ChaCha20-Poly1305 packet path and AEAD caller coverage | BLOCKED on candidate-specific evidence connecting the selected stream backend and Poly1305 owners to the IKE and ESP seal/open call sites, including full blocks and tails. [Candidate matrix](e1b-candidate-reconciliation.md) |
| Provider-wide E1b | BLOCKED while remaining reachable caller and backend rows are reconciled. |

Prioritize ChaCha20-Poly1305 next. The earlier keystream and Poly1305 reviews accepted scoped fixes on older artifacts. The current candidate has linked seal/open and bad-tag tests, but the provider-wide matrix still calls for a current build map of runtime dispatch, packet XOR and tail handling through `RustCrypto::seal_with_checkpoint`, `open_with_checkpoint` and the ESP packet processor. Match each reachable ARM64 NEON and x86-64 SSE2/AVX2 path to its historical approval. Confirm which code the qualified AVX-512 host actually selects. Inspect the original packet and one-time MAC key owners on normal return, tag rejection, error and applicable unwind. Rerun RFC 8439 known answers, long packet, partial tail and rejected-tag checks on matching-symbol ARM64 and qualified AVX-512 CI, then obtain independent re-review. [ChaCha packet review](e1b-chacha-packet-erasure.md) · [Poly1305 review](e1b-poly1305-arithmetic.md)

This is an evidence gap with no newly confirmed spill. The original E1 destruction requirement and selected SC-12, SC-13, SA-11 and SR-4 engineering evidence apply. This note records a review of existing reports and source entry points. It includes no new build or independent assessment. [Initial review](secure-engineering-v3.md)
