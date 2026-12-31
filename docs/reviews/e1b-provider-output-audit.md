# E1b provider output copies and AVX-512 validation

**Release decision · HOLD**

The provider now writes HMAC and ML-KEM outputs directly into zeroizing storage and assembles the SLH-DSA private key in its owned buffer. The linked audit still found a separate Rust return-value move in the HMAC and ML-KEM paths. Full provider spill erasure remains open.

## Snapshot and evidence

Private repository commit `5b32007bee20abb32ead04e1a290c99eb9498de1`, tree `1efa420cb4bd7f8d3c5d0ee3aee9d960aa4c8fee`. The comparison baseline is the [native digest-erasure artifact](e1b-extended-erasure.md). CI used Rust 1.100.0, LLVM 23.1.5, and the production profile for `x86_64-unknown-linux-gnu`. [Native CI and AVX-512 run](https://github.com/1456055067/usg-ipe/actions/runs/52224948313)

| Native production bundle | Identity |
| --- | --- |
| ELF SHA-256 | `55a706d78b6245e22dd2d0c5f439a0cc3161de216d3f439e7417626e300ca287` |
| Debug SHA-256 | `99dfc5e94f4af11850c3fdf3c02c5881176b20f2a0591558d9a7f5aa4797d4bd` |
| Paired build ID | `92b2680c470832ce1e6fab9ed9259c14` |
| ELF debug-link CRC | `eea68263` |

Local locked Clippy and all 47 release tests passed. The Linux verification job passed and published the production ELF and matching debug symbols. The separate AVX-512 job verified the downloaded package manifest and loader resolution before running the HMAC and ML-KEM checks against that library. The manual dispatch skipped the push-only attestation job.

## Provider erasure audit

| Boundary | Disposition | Evidence and remaining acceptance |
| --- | --- | --- |
| HMAC output · High | PASS for removed intermediate | HMAC finalizes into `Secret` storage through the digest API. This removes the separate MAC-result array in the provider. The conditional digest cleanup from the previous E1b pass still applies. |
| ML-KEM shared output · High | PASS for removed intermediate and early rejection | Encapsulation writes into the provider's zeroizing output buffer. Decapsulation always computes the fallback from `J` and conditionally assigns the validated candidate in place. The responder rejects undersized ciphertext buffers before parsing the public key or requesting randomness. The release suite checks the NIST valid and implicit-rejection vectors and exercises early rejection for both parameter sets. |
| SLH-DSA key serialization · High | PASS for removed intermediate | Key generation fills the three seed components in the returned private-key buffer and appends the root from the public key. This removes the separate serialized private-key array and preserves the FIPS 205 field order. [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) |
| Owned `Secret` return · High | FAIL for complete spill erasure | Linked HMAC and ML-KEM paths still move an initialized `Secret` aggregate from a local slot to caller return storage. Wiping the live owned value does not establish a wipe of that moved-from slot. The crypto owner must migrate the affected boundaries to caller-owned storage or demonstrate equivalent erasure without changing the allocation contract. Acceptance is independently reviewed linked dataflow and exit coverage. |
| Other provider frames · High | BLOCKED | The source audit traces ECDH private and shared-key wrappers, AEAD schedules, and ML-DSA and SLH-DSA key and signing paths to their existing storage contracts. The compiled secret-bearing slots in these primitive frames, their transitive calls, and unwind paths still need an inventoried erasure contract. Existing explicit wipes and KATs give storage and functionality evidence for their stated scope. |
| Native x86-64 artifact test | PASS | The CI verify job built and exercised the production library and verified its matching debug symbols. |
| Native AVX-512 execution | PASS for linked functional checks | A GitHub-hosted Linux VM on an AMD EPYC 9V45 exposed `avx`, `avx2`, `avx512f`, and `avx512vl`. The runtime check confirmed AVX-512F and OS vector state. HMAC-SHA-384, HMAC-SHA-512, ML-KEM-768, and ML-KEM-1024 passed with the loader bound to the exact downloaded library. The run supplies functional evidence. The erasure findings rely on linked-code inspection. |

Independent read-only reviewer `e1b_provider_outputs` recomputed all four artifact hashes, matched the ELF and debug symbols by build ID and debug-link CRC, and checked instruction bytes against the packaged ELF. The reviewer approved the intermediate-buffer removals and the early ML-KEM rejection. Inspection confirmed the remaining by-value `Secret` copies on the HMAC and ML-KEM success returns, including the ML-KEM responder's final staging slot. E1b stays on hold pending erasure of these slots and verification of transitive provider and unwind coverage. [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25) · [Zeroize 1.9.2](https://docs.rs/zeroize/1.9.2/zeroize/) · [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
