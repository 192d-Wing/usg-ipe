# Provider-wide E1b candidate reconciliation

**Release HOLD. Provider-wide E1b FAIL.** Candidate source 4965f661c96b3f98141f93a3ea395b8d15f56089, tree be6ae9cfe3e346a3a10c45761908c833935b703e, is taken from the isolated CI checkout. Codex assembled this reconciliation against that immutable snapshot on 2026-12-31 UTC. The development workspace contains accumulated changes and is outside this approval. The candidate uses locked dependencies, Rust 1.100.0, LLVM 23.1.5 and the production profile targeting aarch64-unknown-linux-gnu and x86_64-unknown-linux-gnu. The default and forced software AES builds are configurations of the same source candidate with distinct ELF identities. [Baseline native run](https://github.com/1456055067/usg-ipe/actions/runs/52869252497)

## Reachable paths and evidence

The inventory covers the built-in RustCrypto provider and concrete linked Rust reference host. Third-party Provider implementations and distinct deployment binaries require their own evidence. IKE and ESP borrow traffic keys from stable owners. Public convenience APIs may return wiping heap owners. Native host fixtures show those API and lifecycle boundaries where invoked. Linked owner probes, linked leaf probes, functional tests and historical instruction reviews cover different properties.

| Path and selection | Verified on the candidate baseline | Evidence still needed |
|---|---|---|
| HMAC-SHA-384/512 and PRF+. Portable SHA-512, ARM SHA-512, x86 AVX2, AVX-512 register cleanup boundary | Native portable and accelerated compression leaves, short and long HMAC outputs and typed unwind, selected rekey PRF+ normal and fault paths. IKE init, intermediate, auth MAC, COOKIE and suffix rekey fixture assertions passed. | Full static map from each provider and public schedule entry point to normalization, seed/result copying, and every applicable rejection/unwind edge. Match historical [PRF+](e1b-prf-rekey-owners.md), [external PPK](e1b-public-ppk.md) and [unwind](e1b-transitive-rekey-unwind.md) inspections to the candidate. |
| AES-256-GCM. AES instructions or fixslice, x86 AES/VAES and ARM AES dispatch where selected. GHASH/POLYVAL uses PCLMUL, PMULL or portable selection. CTR and nonce/salt owners are distinct. | CAVP and linked seal/open/bad tag. IKE checkpoints cover sampled GHASH/tag-mask scratch on normal, rejection and unwind, including both rekeys and fragmented follow-up. | Hardware admission and forced software AES variant run below. For the default ELF, carry forward [hardware GCM](e1b-hardware-aes-gcm.md), [software CTR](e1b-ctr-register-erasure.md) and [J0](e1b-gcm-counter-state.md) only after code, unwind and dispatch equivalence. A forced AES build does not force portable GHASH. |
| ChaCha20-Poly1305. Borrowed packet stream with x86 AVX2/SSE2 or ARM NEON on the observed hosts, and scalar packet MAC. The candidate flags omit the ChaCha AVX-512 backend cfg. AVX-512 erasure boundaries do not imply ChaCha AVX-512 dispatch. Distinct generic dependency backends require a reachable call edge. | RFC 8439 and linked seal/open/bad tag. Sampled packet core and MAC owners on the IKE matrix and outbound DELETE fault sites. | Confirm packet-path leaf and tail coverage, including any reachable dispatch variants and the seal/open handoffs in the default ELF. [ChaCha packet](e1b-chacha-packet-erasure.md) · [Poly1305](e1b-poly1305-arithmetic.md) |
| P-384 and X25519. Native private field/workspace leaves for both Linux targets. Public parsing and low-order/all-zero rejection at wrapper boundary. | Linked agreement, both field leaf aliasing and register/scratch erasure probes. Historical reviewed private workspace scopes supersede the earlier spill findings for those linked versions. | Match parent private-key/result workspace normal, rejection and applicable unwind edges on the candidate. A call-free leaf has no synchronous unwind point inside it. [Curve review](e1b-linux-curve-workspaces.md) |
| ML-KEM-768/1024. Seed rebuild, keygen, encapsulation, decapsulation and implicit rejection. Linux private NTT/base products and portable or accelerated SHA3/Keccak. | Native known answers, NTT and arithmetic leaves, both G shapes and native Keccak modes. | Match parent seed, noise, implicit rejection and key handoff workspace destruction, including applicable unwind. Historical arithmetic fix applies to the audited workspaces and backends on its source builds. [Arithmetic](e1b-ml-kem-arithmetic.md) · [G finalization](e1b-ml-kem-g-finalization.md) |
| ML-DSA-65/87 and SLH-DSA-SHA2-256s. Key generation, signing scratch, rejection, output and verifier boundary. Uses SHAKE/Keccak for ML-DSA and SHA-256/512 for SLH-DSA. | Native signature KATs and linked functional checks. Packaged ML-DSA attempt and hint probes, plus portable and accelerated SHA2 and Keccak leaves. | Candidate linked signing rejection/unwind workspace and SLH-DSA seed, PRF and FORS/WOTS parent paths. Leaf PASS does not cover transitive parent spills. [Signing](e1b-signing-workspaces.md) · [SampleInBall](e1b-ml-dsa-sample-in-ball.md) · [SLH private leaves](e1b-slh-private-leaf-erasure.md) |
| IKE and ESP owners. Negotiation and rekey scratch, borrowed/owned Child KEYMAT, explicit/implicit IV, candidate and installed SAD state, teardown. | Linked host lifecycle, rollback and teardown. Final rekey witnesses sample original slots and register boundaries. Inbound IKE samples include 216 open cases and 12 prior transitive fault cases. | Reconcile alternative public entry points and exact ESP caller-owned/allocated cleanup with [ESP plaintext](e1b-esp-plaintext-unwind.md) and [owned KEYMAT](e1b-owned-child-keymat.md). IKE owner evidence is scoped to the observed faults. |
| Host and runtime. Reference host sets policy before acquiring keys. Pinned loader/libc/libgcc/libstd for catch_unwind. | Linked startup policy and runtime IDs, bounded retired stack and ABI-saved register samples, selected AVX-512 volatile boundaries. | Match live synthetic OS context evidence to the agreed CI profile and candidate host. Distinct deployed host policies require separate verification. [Host process policy](e1b-reference-host-process-policy.md) |
| SHA-1 NAT detection | Public SPI/address/port input under RFC 7296. | N/A for secret erasure within the NAT detection operation. |

## Gates and finding dispositions

| Gate | Result |
|---|---|
| Candidate baseline local and native gates | PASS within original scope. Formatting, locked offline Clippy on all targets with warnings denied, locked offline release suite with warnings denied. 88 passed and one optional stack check ignored locally. I reran the three local commands on the clean candidate. Baseline native matching-symbol host/provider packages and qualified AVX-512 verified in the fragmented follow-up review. |
| Supplemental backend executions | PASS within the selected backend scopes on ARM64 and qualified AVX-512. [Forced software AES](https://github.com/1456055067/usg-ipe/actions/runs/52870934984) · [Hardware admission](https://github.com/1456055067/usg-ipe/actions/runs/52871044068) |
| E1b-GHASH-PORTABLE | FAIL. Both candidate ELFs contain a reachable portable GHASH block path with an unwiped key-derived spill on normal return. |
| E1b-TRANSITIVE-COVERAGE | BLOCKED. Provider and CI owners need matching code/unwind and runtime evidence per remaining caller/backend/exit row. Findings from older artifacts are historical until mapped to the later fix and current compiled path. |
| Independent reconciliation | Read-only automated reviewer candidate_e1b_review independently verified the inventory, 33 hashes per native package, symbol pairs, runtime pins and linked disassembly. Verdict FAIL for E1b-GHASH-PORTABLE. Remaining transitive coverage is BLOCKED. |
| Release | HOLD. |

The latest native debugger samples recognizable eight-byte owner fragments in bounded stack and saved-register regions, with selected volatile boundary checks. That measurement cannot demonstrate exhaustive erasure of transformed copies or asynchronous capture. The controls crosswalk is limited to engineering evidence for SC-12 key destruction, SC-13 approved primitive behavior, SA-11 test and review and SR-4 artifact identity. The Power of Ten scope covers fixed buffer bounds, bounded work, guarded lifetimes, checked error paths and warnings-denied CI. The protocol and primitive evidence uses RFC 7296/9370, RFC 8439, NIST CAVP AES-GCM and FIPS 203/204/205 as applicable. Formal system assurance remains outside these artifacts.


## Baseline artifact comparison

Both cached baseline packages passed all 33 SHA-256 entries. Section hashes independently recomputed during reconciliation match each candidate provider against the corresponding 960f640, b04a2ea and e46c684 provider for .text, .rodata, .eh_frame, .gcc_except_table, .rela.dyn and .rela.plt. This supports carry-forward of the provider instruction findings in those reviews within their original runtime and backend scopes. Host code may differ with fixture changes. The candidate's native host runs supply its own evidence. Earlier provider artifacts with different section hashes need narrower machine-code and unwind comparisons before their verdicts can be transferred.

| Baseline target | Provider build ID and debug-link CRC | Reference host build ID and debug-link CRC |
|---|---|---|
| ARM64 | 6c65af701afa0cd2478685135ccde6e8 / 2594f1fb | a34bc6f88110264d649df76e15fb25ff / 11ddfed2 |
| x86-64 and AVX-512 | a1d596797033080d74ad9038db182853 / aea1971d | 271dd60d7bce1f50058d9e80b7c22064 / 91687f6b |


## Confirmed finding E1b-GHASH-PORTABLE

**High severity.** The independent reviewer traced the portable branch of POLYVAL State::proc_block in both exact default-profile candidate ELFs. GHASH uses this backend when the CPU feature token selects portable multiplication. The spill survives normal return outside the guarded state, so the candidate fails the requirement to erase temporary key-derived working state at routine exit.

| Candidate ELF | Key-derived store | Return without a wipe |
|---|---|---|
| ARM64 | Loads H at 0x930e4. Multiplies at 0x93110 and writes the derived value at 0x9311c to sp+216. The same slot is later read at 0x936e4. | Frame is restored at 0x93748 and returns at 0x93764. |
| x86-64 | Loads H at 0xe70cc and 0xe70cf. Writes a value derived from H at 0xe710e to rsp−0x30. The same slot is later read at 0xe7455. | Restores saved registers and returns at 0xe78db. |

The hardware path is gated by the ARM AES/PMULL query or x86 AVX/PCLMUL support. Runtime admission to hardware on CI does not remove the portable branch from the candidate. The forced software AES flag selects fixslice AES but leaves the hash dispatch independent. Verification of this finding is static instruction tracing in matching-symbol artifacts. The traced arithmetic branches are call-free with no synchronous unwind edge. Dynamic fallback verification and full transitive cleanup coverage remain blocked. The fallback is reachable under supported CPU profiles whose feature token is false.

**Owner and acceptance.** The crypto provider owner should remove or wipe the portable multiplication temporaries, then independently verify the original spill slots, other stack/register copies and applicable unwind cleanup with the GHASH fallback explicitly selected on both architectures. Require AES-GCM CAVP checks, unchanged tag rejection and a native execution witness for the fallback. This audit records the defect and halts approval. Remediation and re-review remain open.

The independent reviewer also compared the portable branch bytes across default and forced-software-AES packages. The matching ARM64 branch range is 1,700 bytes with SHA-256 ea91c58d2aee9d016d4f41b2c7ac64a5ba5da7cec9f0bc3db90ea5a76666eb95. The matching x86-64 range is 2,264 bytes with SHA-256 ada00adabc9db82af95024287a88e69d6bca13523524eb585f93ee894b18c7e0. This extends the instruction finding to the supplemental configuration. Targeting a separately compiled portable POLYVAL module would not verify the default ELF's runtime fallback branch.

| Supplemental configuration | ARM64 provider ID / debug CRC | x86-64 provider ID / debug CRC |
|---|---|---|
| Hardware AES-GCM and GHASH admission | c20e68f4ac03a532952a0ab87d51df1d / a6bb7108 | ecc7038778dc6f72066c3e380f13dac5 / 7e188df6 |
| Forced software AES | 1b5812a172f916e88ad94997c4ff136a / 606c7e4e | b33559a4a7c61a793c0e73ba9cb8e986 / fae038e1 |


Both supplemental AVX jobs first stopped at CPU qualification on EPYC 7763. Attempt 2 reused each respective package. Hardware admission passed on AMD EPYC 9V45 with execution log SHA-256 41bb943981bd9aa1fbd4ed0f11e18d45f91038cdde2fab72432640f8f1a275b7. Forced AES passed on Intel Xeon 6975P-C with execution log SHA-256 767111d395549416df7e4d3570895b931956d52183db3c454ad29e92751e14b1. Both qualified runs confirmed CPU and OS vector support and passed 216 inbound opens, 12 prior faults and 16 AVX register boundaries with pinned runtimes. The manual dispatch skipped push-only attestation. Neither execution demonstrated selection of the portable GHASH branch.
