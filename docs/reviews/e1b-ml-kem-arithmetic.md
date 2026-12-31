# E1b ML-KEM arithmetic outside the NTT

**Scoped E1b PASS. Provider-wide release remains on hold.**

Candidate `91be4562d4461a839f8f06d27d6293d5feb4ceaa`. Intermediate `cc9f0c9ea3f18d76fad0a48cc06db81cebfcc9d4` has the same production implementation. The final revision corrects three standalone test-helper issues: a missing test import, an inherent method on a dependency type alias, and an unused test constructor. Audit baseline `701114b2e54452d7c2a3071d60239a05c15b46f2`. The implementing agent used the isolated clean checkout. The independent automated reviewer was read-only, separate from the author, and audited both baseline ELFs and the final artifacts. Native production jobs use Rust 1.100.0, locked dependencies, matching split debug files and software AES forced.

## Confirmed baseline findings

| ID | Severity and evidence | Required correction |
|---|---|---|
| E1b-KEM-PREPARE | High. ARM64 `PreparedNtt::new` at `0xc50fc` and x86-64 AVX2 at `0x11aef0` returned with private coefficient lanes live. Key generation and encryption copied intermediate prepared vectors through raw staging slots. Applicable Rust landing pads wiped the eventual guard and left raw copies intact. | Provider owner eliminates prepared private vectors from key generation and encryption and verifies the exact caller and leaf routes. |
| E1b-KEM-PRODUCT | High. ARM64 dot product at `0x71994` retained a canonical 512-byte result at `sp+0x600`; x86-64 scalar and AVX2 paths retained analogous slots. ARM64 matrix transpose assembled secret rows and a vector in its own frame, beyond the cleanup for individual reduction buffers. | Provider owner writes into original row owners. Verify original destinations and absence of private raw return copies on normal and applicable unwind edges. |
| E1b-KEM-NOISE | High. ARM64 encryption reused unguarded return staging at `sp+0x46ce` for plaintext-dependent expanded message and polynomial sums. Later unwind cleared only destination copies. | Provider owner adds noise and message bits directly to the guarded polynomial, and compresses from that polynomial to the destination. |
| E1b-KEM-REJECTION-CANDIDATE | High. On both targets and parameter sets, the recomputed ciphertext crossed an unguarded return slot before entering its owner. Most of that raw candidate survived normal and applicable SHAKE-rejection unwind. | Write directly into the checked and guarded candidate, consume it with a fixed-length constant-time selection, and independently trace both exits. |

The baseline reviewer matched 13,556 ARM64 and 28,576 x86-64 executable bytes and traced the applicable LSDA routes. The required property is destruction of private-derived scratch at its ownership boundary, including compiler copies, spills and working registers.

## Implementation

FIPS 203 base-case multiplication now accumulates directly into original canonical output polynomials, one term at a time. Matrix and transpose callers pass their destination rows in place. Linux scalar leaves handle polynomial add/subtract, private bit injection and compression into the destination, with fixed public memory schedules and explicit working-register erasure. An independent check of the compression reciprocal matched exact rational rounding for all canonical coefficients at the supported widths.

Encryption packs each row directly into the caller's ciphertext. Decapsulation creates its guarded candidate before re-encryption. A separate leaf compares the whole ciphertext and selects the original shared-key output in one fixed-size pass. The decision mask stays inside that leaf. Ordinary encapsulation returns the public wire ciphertext. The prior private NTT approval and hash or protocol behavior are outside the arithmetic changes. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)

## Evidence gates

| Gate | Result | Evidence |
|---|---|---|
| Local formatting, locked Clippy and release tests | PASS | macOS release tests passed with software AES forced, including both ML-KEM ACVP parameter sets and implicit rejection. Cross-release library builds succeeded for both Linux targets. Three runs each retained the macOS stack budgets at 556 KiB hybrid, 172 KiB Child SA rekey and 108 KiB IKE SA rekey. The existing no-allocation tests passed. In a temporary standalone copy with the root primitive patches and uncached Criterion benchmark dependency excluded, all 42 vendored ML-KEM library tests passed with warnings denied. |
| Supplemental AArch64 arithmetic | PASS | The assembly instructions, with Mach-O symbol directives for local execution, matched reference base, add/subtract, message and compression results. Compression exercised every canonical input at widths 1 through 15. The rejection selector matched equality and all single-byte mismatches at 768, 1088 and 1568 bytes. This is supplemental functional evidence. |
| Final native ARM64 | PASS | Neoverse N2 passed 59 release tests and the packaged base-product arithmetic and register-erasure probe. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52402073104/job/162092781099) |
| Final native x86-64 and AVX-512 | PASS | The AMD EPYC 9V74 build job passed 60 release tests, advisories, inventory and linked probes. The AMD EPYC 9V45 job confirmed AVX-512F and OS vector state and repeated the probe on the exact packaged ELF. [x86-64 build](https://github.com/1456055067/usg-ipe/actions/runs/52402073104/job/162092781543) · [AVX-512 run](https://github.com/1456055067/usg-ipe/actions/runs/52402073104/job/162094996116) |
| Independent final re-review | PASS within scope | A separate read-only reviewer matched both native ELFs to their symbols and inspected linked call paths, original owners, registers and applicable unwind cleanup. |

### Artifact identity

| Target | GNU build ID | Debug-link CRC | ELF SHA-256 | Symbols SHA-256 |
|---|---|---|---|---|
| ARM64 Linux | `17a5f103e8492253c99ad360592ffefb` | `873516a8` | `6e6ebeb5ba4fdefe4bc8755788faad32e24bea600df6934b71c0225fc20401f0` | `431c2defc665fdd0df15f63cb76513c4cca5e961a5383bdae96733e6d054de6f` |
| x86-64 Linux | `2496ac14a78cbe9bc493c64a9107f73d` | `c6187280` | `da92bd6b03d0cac8269840fe87e581b9d80ff43131f3c91ed6d5c13fba604e29` | `fd86649d9fef5106232be46395bf812866b2d7d779d37d0eda8889e9967bf28a` |

The packaged base-product probe checks arithmetic against an independent modular reference with known edge cases, up to four accumulating terms and explicit inspection of the leaf's secret-working registers immediately after return. Native ACVP known answers include valid and invalid-ciphertext decapsulation for both parameter sets. The call-free leaves have no synchronous Rust unwind edge. Rust owner cleanup is established from the exact landing pads and call-site ranges. Existing typed HMAC unwind fixtures continue to exercise the HMAC scope.

The engineering crosswalk covers SC-12 destruction, SC-13 correctness, SI-10 checked boundaries, SA-11 independent testing and SR-4 artifact identity. Fixed public loop bounds and absence of new success-path allocations were screened under the Rust adaptation of the Power of Ten. Formal assessment and asynchronous OS context erasure remain outside this scope. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)

## Final ARM64 re-review

The independent reviewer matched 16,756 scoped executable bytes to the split symbols. Both candidate owners are written directly at `sp+0x60`. Landing pads at `0x73a00` and `0x73cf0` cover encryption, rejection derivation and selection and wipe the original 1,088-byte and 1,568-byte candidates. The normal paths clear the same buffers. Key generation and encryption write guarded matrix row owners. Encryption owner pads at `0x86f9c` and `0x87d68` clear the initialized transpose workspaces. Decryption subtracts and compresses in place. All five raw leaves are call-free and stackless, with fixed public memory schedules and explicit working GPR and NZCV erasure. The scoped ARM64 re-review passed for the four baseline findings.

## Final x86-64 re-review

The independent reviewer matched 22,908 scoped executable bytes to the final split symbols. The direct encryption and selection calls use the original candidate at `rsp+0x80`. Native pads at `0xa37a4` and `0xa3ba4` cover encryption, rejection derivation and selection, erasing all 1,088 or 1,568 bytes of the respective owners. The normal paths erase those same buffers. Row products and direct compression target their original owners. The five raw scalar leaves are call-free and stackless and erase their data-bearing GPRs and reset flags before return. Their public memory schedules and borrow ranges passed review. Native execution and the separate AVX-512 exact-package job passed the arithmetic-oracle and register-erasure probe.

The reviewer approved E1b-KEM-PREPARE, E1b-KEM-PRODUCT, E1b-KEM-NOISE and E1b-KEM-REJECTION-CANDIDATE on both final architectures. Statistical timing and runtime throughput remain unmeasured. The arithmetic scope leaves other KEM operations and provider-wide evidence to their separate gates.
