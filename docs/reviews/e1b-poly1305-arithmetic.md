# E1b Poly1305 arithmetic and finalization

**Release decision remains HOLD.** Independent re-review passed the provider's Poly1305 packet arithmetic and finalization on native ARM64 and AVX-512 x86-64 Linux. Other provider paths and the separately callable generic AVX2 implementation are outside this verdict.

## Scope and snapshot

Assessment date 2026-12-29 UTC. Codex implemented candidate `98f4b08077db59f6860edf2039cbe9dce4b225c4` (tree `8006003be3209a952fa090509165f3d145bca7db`) from baseline `5eff2e94f9a364dcb8f8278f18ecce2ac4e87c2d`. The signed CI snapshot came from the isolated checkout. The main workspace contains earlier changes. Native production packages use Rust 1.100.0 and the locked production profile. [Baseline CI](https://github.com/1456055067/usg-ipe/actions/runs/52423593938) · [Candidate CI](https://github.com/1456055067/usg-ipe/actions/runs/52425409362)

The provider uses a scoped scalar accumulator on both targets. The original one-time key and MAC have separate wiping owners. The block multiply writes five wide coefficients directly into one guarded array and reduces into the original accumulator. Final reduction operates in place. Tag generation writes directly into caller storage, including the guarded expected tag on open. Rejected authentication erases the expected tag and does not invoke packet XOR. The provider's existing packet-scope register scrub runs after the owners are destroyed. The scalar backend replaces AVX2 in this provider path. Its throughput impact was not measured. [RFC 8439 §2.5](https://www.rfc-editor.org/rfc/rfc8439#section-2.5)

## Findings

| Finding | Baseline evidence and impact | Remediation and required re-review |
|---|---|---|
| E1b-POLY1305-PRODUCTS, high | x86 scalar `compute_block` at `0xdddf0` left unreduced key and accumulator limbs in the red zone. The deployed x86 AVX2 path staged expanded multipliers in the stack, including a shaped key lane in the red zone of the multiplier builder. | The provider owner selects the scoped scalar backend, with products written into the original guarded array. Verify all five direct outputs, the 40-byte wipe and the absence of other keyed spills. Generic AVX2 code remains callable outside this provider path. |
| E1b-POLY1305-FINALIZATION, high | x86 AVX2 finalization at `0xdcf40` used unwiped accumulator and pad temporaries. ARM64 arithmetic and the provider finalization path put keyed carries in x18, which the ABI-preserving outer scrub leaves alone. | Stage reduction and tag packing so they fit in caller-saved registers. Review constant control flow and the absence of secret x18 uses and unreleased spills. |
| E1b-POLY1305-EXPECTED-TAG, high | The provider opening path materialized the expected tag in an unguarded slot on both architectures, at ARM64 `fp−0x40` and x86-64 `rsp` in the examined packet scopes. | Finalize directly into the initialized guarded tag. Review wipe and owner destruction on normal return, rejection and applicable synchronous Rust unwind. |

## Verification

| Gate | Status | Evidence |
|---|---|---|
| Local locked build and correctness | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` and signed-tree diff whitespace checks passed. RFC 8439 AEAD, Appendix A.3 vectors 8 and 9 and typed scoped Poly1305 unwind tests passed. |
| Supplemental scalar primitive tests | PASS within test scope | All six vendored integration tests passed in an offline temporary copy. Standalone builds of both baseline and candidate lacked the workspace's `hybrid-array/zeroize` feature unification. The successful copy enabled it explicitly and forced scalar Poly1305. |
| ARM64 macOS stack regression check | PASS | Effective guarded budgets of 556 KiB for negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey each passed three times with software AES forced. |
| Production-profile cross previews | PASS within preview scope | Both linked previews were inspected with `llvm-objdump -d --demangle`. The local Zig linker reported a deprecation warning and the local ARM64 wrapper filtered an unsupported linker option. Review of the exact native packages is the disposition basis. |
| Native ARM64 and independent review | PASS within reviewed scope | Neoverse-N2 ran the packaged ELF and passed long ChaCha20-Poly1305 seal, open and rejection tests. The independent reviewer checked the exact linked cleanup paths on return and applicable unwind. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52425409362/job/162171586018) |
| Native x86-64 and dedicated AVX-512 | PASS | The production-linked consumer passes long ChaCha20-Poly1305 seal, open and rejection. The initial dedicated runner was an EPYC 7763 without AVX-512F and stopped at the capability check. Rerunning only that job on an Intel Xeon Platinum 8573C verified AVX-512F, OS vector state and the same packaged ELF. [x86 packaging](https://github.com/1456055067/usg-ipe/actions/runs/52425409362/job/162171585669) · [AVX-512 rerun](https://github.com/1456055067/usg-ipe/actions/runs/52425409362/job/162173750054) |
| Provider-wide E1b | BLOCKED | Broader provider coverage, statistical timing and erasure of asynchronous OS context are separate assessments. [Provider follow-up](e1b-provider-erasure-followup.md#open-findings) |

The engineering crosswalk covers SC-12 for keyed owners and working state, SC-13 and SI-10 for RFC 8439 and rejection, and SA-11 and SR-4 for independent review and artifact identity. Power of Ten screening covers fixed limb counts, bounded processing, no new allocations and owner-scoped use of unsafe zeroization. [RFC 8439 Appendix A.3](https://www.rfc-editor.org/rfc/rfc8439#appendix-A.3) · [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)

## Independent reviewer

Read-only automated reviewer `poly1305_review` independently checked the original native artifacts, reproduced the clean candidate's 20-test KAT suite and checked the arithmetic recurrence and canonical reduction against 4,000 deterministic inputs using RFC 8439's integer equation. The independent native review pairs ELF and symbols by hashes, GNU build IDs and debug-link CRCs, and inspects disassembly and decoded exception tables. The typed unwind test is a separate native release test. Erasure on applicable unwind in the packaged code is verified using linked cleanup code and tables.

### ARM64

The native ARM64 ELF and symbols share build ID `289f9a4eb1fc7cb8fec3a88f7f5d9015` and debug-link CRC `7069a782`. ELF SHA-256 is `ff58ed6bf46db7b107af0e9d075692e71db70781c042315dfb112684b0618563`. Symbols SHA-256 is `976838486c2d35eee7750f6615ad105e98355eb6d88d1b1d7cea4f8db25deb0f`.

The reviewer traced direct scalar calls from packet seal and open, branchless product and finalization leaves without spill slots or secret x18 use, and the product wipe at `0x8c45c`–`0x8c46c`. The expected-tag wipe at `0x8b91c`–`0x8b958` precedes the result branch. The linked landing pad drops the same tag owner and then wipes the original MAC state. The fixed-size arithmetic leaves have no synchronous Rust unwind edges. The provider register scrub is reached on return and applicable unwind at `0x6c098` and `0x6c0b8`.

### x86-64

The native x86-64 ELF and symbols share build ID `cf701051e749f654eaa5ce358202989e` and debug-link CRC `ec22ec02`. ELF SHA-256 is `2951ffc41fc3734a015312aaf802536f457836577a7fde75c058896a0f372485`. Symbols SHA-256 is `a14e2bf24d7723f5ac741cba5505e5a000ea3c78c453f832c053d2efe0e3fece`.

The reviewer resolved packet update and finalization directly to the scalar backend, with no AVX2 fallback. The product, reduction, canonicalization and tag-store leaves had no stack operands or conditional branches. The 40-byte product wipe is at `0xdcaf7`–`0xdcb1a`. The expected-tag buffer is erased at `0xda258`–`0xda2a2` before the result branch. Linked unwind reaches the same tag owner and then erases the original MAC. The final register scrub is called at `0x97679` and `0x9768d` for return and applicable unwind.
