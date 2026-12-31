# E1b caller-owned HMAC and ML-KEM outputs

**Release decision · HOLD**

The provider now writes HMAC and shared-key results to caller-owned, zeroizing `Secret` buffers. Its three affected methods return unit or public response length. The previous [native output audit](e1b-provider-output-audit.md) found a separate compiler-generated stack copy when each method returned its `Secret` by value. This review follows those boundaries into the exact Linux production ELF.

## Snapshot and scope

Assessment date 2026-12-28 UTC. CI commit `e530e4e104a1f3ebdc333250fd391c0db457957c`, tree `879eedd8cf4901e83ffc4d00ff6e7177d50c0b9d`, based on `5b32007bee20abb32ead04e1a290c99eb9498de1`. Codex authored the implementation and staged only the seven affected code and test files in the CI checkout. The private repository uses Rust 1.100.0 and the `production` profile for `x86_64-unknown-linux-gnu`. [Native verification run](https://github.com/1456055067/usg-ipe/actions/runs/52227792298)

The provider borrows the initiator's private seed. The IKE state machine drops that seed in place after use, including on errors and Rust unwind. Initial and intermediate exchanges use local zeroizing outputs. Both rekey exchanges write directly into pending SA slots, which are cleared in place after derivation or failure. PRF+ swaps references between two zeroizing buffers. IntAuth writes the next request and response tags into separate slots, commits both on success and clears superseded or incomplete values. The provider trait and its implementers require migration to the new signatures. The algorithm identifiers, key schedule input ordering and interoperability profile follow the prior implementation. [RFC 7296 §§2.13–2.18](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.13) · [RFC 9242 §3.3](https://www.rfc-editor.org/rfc/rfc9242.html#section-3.3) · [RFC 9370 §2](https://datatracker.ietf.org/doc/html/rfc9370#section-2)

| Native production package | Identity |
| --- | --- |
| ELF SHA-256 | `161baf9513c8820b401141f6cbe4bac70799d72515aadb123e2087c0344d202b` |
| Debug SHA-256 | `27e166ca05685046e8d03f2b0db4dbb8df2fd69f1a1e8e13fb7fd939df3bc793` |
| Shared GNU build ID | `79e250b7f3e0a5a04caa63d4240c28b0` |
| Debug-link CRC32 | `f9a13ea6` |
| Compiler | Rust `1.100.0`, LLVM `23.1.5`, `RUSTFLAGS=-Dwarnings` |

## Verification and independent review

| Gate | Disposition | Evidence |
| --- | --- | --- |
| Local Rust verification | PASS | `cargo fmt --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `cargo test --locked --offline --release` passed on ARM64 macOS. 48 tests passed. The isolated stack-budget helper is ignored during the default suite. |
| Primitive and schedule behavior | PASS | ACVP HMAC known answers, ML-KEM known answers for both parameter sets, and valid and implicit-rejection vectors using the primitive's write-into routine. The wrapper tests exercise malformed ciphertext and undersized responder outputs with sentinel checks. The fixed transcript vector covers an unsuccessful update followed by a successful one. |
| State and resource regression | PASS | The pending-slot unwind test checks rollback. The hybrid setup and both SA rekeys pass the zero-allocation test. The independent reviewer ran the macOS guarded stack fixture twice at each previously measured completion threshold of 556, 172 and 108 KiB respectively. |
| Exact native ELF and symbols | PASS | Native Linux verification passed 49 release tests, including the Linux-only digest unwind test. Packaging compared linked and packaged code, paired the build IDs, and ran the dynamically linked consumer. The downloaded package passed all four manifest hashes. The debug-link CRC and build ID match the split symbols. Manual dispatch skipped the push-only attestation. |
| Native AVX-512 functional coverage | PASS | Linux `7.0.0-1018-aws` on an Intel Xeon 6975P-C KVM guest exposed AVX, AVX2, AVX-512F and AVX-512VL. The separate job verified and reused the package. The consumer confirmed CPU and OS feature support, the loader resolved the packaged ELF, and both HMAC and both ML-KEM parameter sets passed. Output-copy evidence comes from linked-code inspection. [RFC 4231 §4.2](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2) |
| Known provider output return copies | PASS | Both HMAC finalizers and all four ML-KEM paths write the caller buffer. The separate stack copies of finished results are absent in the production ELF. |
| HMAC keyed-context erasure | FAIL | A separate, pre-existing keyed-context copy remains unwiped on normal return. |
| Provider-wide erasure and constant-time assurance | BLOCKED | The crypto owner must inventory and verify transitive primitive frames, register state, and unwinder coverage with evidence from each approved production target. Passing functional tests cannot establish this property. |

Independent read-only automated reviewer `e1b_caller_buffer_review` raised the unwind regression and cleared it after guards were added. The reviewer reproduced the local release tests and stack fixture, recomputed all bundle hashes, independently paired the symbols by build ID and CRC, and confirmed the loader and AVX-512 execution evidence. The reviewer checked 14 linked call, return and cleanup instruction sequences against the exact ELF bytes. No human approval or formal compliance assessment is recorded.

HMAC outer finalization at `0xcbaeb` and `0xcc1b9` writes directly to the caller. The ML-KEM decapsulation calls at `0xc70b8` and `0xc7338` forward the caller buffer before dropping the reconstructed key. The encapsulation calls at `0xc88c8` and `0xc8bd8` forward the caller buffer. The final response copy at `0xc8bee` carries public ciphertext. Both linked digest variants retain the AVX-512 vector and mask cleanup on normal and unwind paths. The ML-KEM unwind paths drop reconstructed keys before resuming unwinding. The AVX-512 consumer exercises the success paths and the native release suite separately tests Rust unwind behavior.

The scoped control crosswalk uses SC-12 for secret lifetimes, SC-13 for primitive correctness, SI-10 for checked inputs, SA-11 for independent checks, and SR-4 for exact artifact identity and provenance. Code inspection and tests cover the named boundaries. Formal control assessment remains blocked pending system scope, tailoring and assessor records. The Power of Ten screening found bounded PRF+ iteration, no new recursion, allocation-free covered paths, scoped secret storage, checked lengths and return statuses, and a warnings-denied build. Rust unwind guards and test assertions are language adaptations. Full function-length and assertion-density assessment and the existing macro and unsafe dependency inventory remain separate gates. [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [SP 800-53A Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)

### Findings

| ID and severity | Location and impact | Owner and acceptance |
| --- | --- | --- |
| E1b-OUT · High | The prior provider ABI copied finished HMAC and shared-key results from local slots to return storage. The abandoned stack slots extended secret residency. | Crypto owner removed the aggregate return. Independent linked re-review passed for all six finished-output paths. [FIPS 203 §3.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=25) |
| E1b-LIFE · High | Borrowing `Peer::private` and `Peer::pending` in the first revision deferred cleanup until return. A caught panic could retain populated slots. | IKE owner added in-place reset guards. Independent source re-review passed; the pending-output unwind regression passed locally. |
| E1b-HMAC-CONTEXT · High | Both HMAC branches copy 288 bytes of keyed context at `0xcba67` and `0xcc147`. Normal cleanup leaves the source slot unwiped. The reviewer confirmed the same copy in the baseline at `0xe2379` and `0xe2979`. | Crypto owner must eliminate the context move or wipe its source and verify the normal and unwind exits in the exact rebuilt ELF. Open. |
| E1b-TRANSITIVE · High | The compiled lifetime of all remaining key-derived temporaries in dependency bodies, caller state and unwind paths remains unverified. | Crypto owner must enumerate secret-bearing locations and independently verify destruction on each required exit in the pinned production artifacts. Open. |
