# E1b Linux curve workspace erasure

**Scoped E1b PASS** for the requested P-384 and X25519 findings on native Linux ARM64 and AVX-512 x86-64. **Provider-wide release remains on hold.** The independent approval covers the named curve paths.

Candidate `701114b2e54452d7c2a3071d60239a05c15b46f2`. Intermediate `52c19cc65091fa2c424cf1ead2163a3f96568869` had identical curve source and passed native x86-64 release tests. Its x86-64 packaging stopped before the ELF build because the vendor path did not follow the SBOM directory convention. The final candidate corrects the vendor path, and the local inventory command passes. Baseline `393fcfb5308f479894e3023851baedfba9c1a9da`. The build used the isolated clean checkout, Rust 1.100.0, locked dependencies and the Linux `production` profile with split debug symbols and software AES forced.

## What changed

For little-endian x86-64 and ARM64 Linux, P-384 and X25519 perform private coordinate arithmetic inside a zeroizing workspace. The Rust schedules pass slot pointers, scalar-byte pointers and public indices. Call-free native leaves implement field arithmetic, masked selection or swapping, byte export and P-384 scalar range validation. They erase working registers and flags. The arithmetic leaf clears its multiplication scratch, and x86-64 clears the five retired ABI-save slots after restoring the caller's registers. ARM64 uses no stack in these leaves.

P-384 uses a fixed 384-step double/add schedule with complete homogeneous addition and masked selection. It keeps public point validation and produces the RFC 5903 wire coordinates and affine x shared value. X25519 uses the RFC 7748 ladder, clamping, masking of the peer's highest bit and the provider's all-zero policy. Affine conversion uses fixed public exponents. Other platform configurations retain their existing backend. The Linux workspace crate uses the already pinned zeroize dependency. Throughput was outside the tests. [RFC 5903](https://www.rfc-editor.org/rfc/rfc5903.html#section-7) · [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html#section-5) · [NIST SP 800-186](https://csrc.nist.gov/pubs/sp/800/186/final) · [Complete addition formulas, Algorithm 4](https://eprint.iacr.org/2015/1060)

## Verification

| Gate | Result | Evidence |
|---|---|---|
| Local build | PASS | Formatting, locked offline Clippy with warnings denied and locked offline macOS release tests. Linux cross-release compilation and test type checking passed on both targets. Three macOS processes each passed the 556 KiB hybrid, 172 KiB Child SA rekey and 108 KiB IKE SA rekey stack budgets. An initial AArch64 check found an invalid word-load scaling mode. The candidate uses a full-width limb load and passed cross compilation. |
| Supplemental functional comparisons | PASS | The author checked 24,576 AArch64 field results against independent integer arithmetic, including aliasing. An independent ARM64 harness compared 72 P-384 cases and 102 X25519 cases with an OpenSSL-backed oracle, including scalar bounds and noncanonical/high-bit inputs. The harnesses translated ELF directives to Mach-O for execution. |
| Native ARM64 Linux | PASS | Neoverse N2 passed 59 release tests, including the curve oracle comparison, and the linked arithmetic register/stack probe. The ELF and debug link matched. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52398622398/job/162081082980) |
| Native x86-64 and AVX-512 Linux | PASS | Intel Xeon 6973P-C passed the final 60 release tests, advisory scan, inventory and linked probe. AMD EPYC 9V74 verified AVX-512F and OS vector state, matched the exact package hashes, and reran the linked checks. [x86-64 job](https://github.com/1456055067/usg-ipe/actions/runs/52398622398/job/162081083442) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52398622398/job/162083564232) |
| Independent E1b | PASS within curve scope | The read-only reviewer matched final executable bytes and split symbols and traced old-path exclusion, current workspace erasure, and applicable Rust unwind on both targets. |

### Artifact identity

| Target | GNU build ID | Debug-link CRC | ELF SHA-256 | Symbols SHA-256 |
|---|---|---|---|---|
| ARM64 Linux | `7f9e3b127f7c07ff376ee8e6272eb554` | `87755c83` | `dcbfa36358f18b4b51cad343cbbfe76cf1e7ff48d667f2a6ccc0d12c335d04ab` | `30e37e889466bec3a5478cc2f7906a64e1bb51bfbeadeaf65b91288f811bc438` |
| x86-64 Linux | `4eb20db5ede7c0265bd8cc02c1e5100c` | `9e66d34c` | `88678011e30212bf5c7a1881a6f5d9a77dbaa15aeb34c29f7ae617586cb75c81` | `2ce84ccdcce8ebf8a0963f16542b92e8e3c624f9061fca52c8ad0b9b0c60b4b1` |

The linked field probe tests the actual packaged arithmetic leaf for both primes and aliases, and samples used volatile registers, x86-64 retired ABI-save slots and guarded scratch immediately after return. Rust tests assert the RFC 5903 and RFC 7748 known answers, invalid-public-key output preservation, X25519 low-order rejection and acceptance of noncanonical inputs.

The raw leaves have no synchronous Rust unwind points. The separate HMAC typed unwind fixture applies to HMAC. For curve state, exact call-site and landing-pad inspection establish cleanup of the original owners for any applicable synchronous Rust unwind. Asynchronous OS context and register snapshots are outside this scope.

Engineering control coverage is SC-12 secret destruction, SC-13 primitive correctness, SI-10 bounds and rejection, SA-11 independent and native testing, and SR-4 artifact identity. The Power of Ten screening used fixed loop bounds, checked sizes, stack-only workspaces and instruction inspection of the narrow unsafe ABI. Formal assessment requires deployment boundary, tailoring and assessor evidence. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Holzmann, The Power of Ten](https://doi.org/10.1109/MC.2006.212)

## Findings and independent re-review

The baseline findings were High because they left derived key material in compiler return slots after Rust ownership cleanup. The crypto provider owner is responsible for the corrected field boundary. Acceptance requires matching-symbol instruction inspection plus native functional and register/stack probes.

| Finding | Final ARM64 evidence |
|---|---|
| E1b-P384-FIELD | PASS. The Linux production keygen and ECDH entry points reach the fixed workspace path. The original table-selection and affine-return routines have no private provider callers. The new P-384 body at `0x91748` erases the original 3,840-byte coordinate buffer and 112-byte arithmetic scratch at `0x91b34–0x91ba4`. The applicable Rust landing pad clears the same owner at `0x91bc8–0x91c44`. |
| E1b-X25519-FIELD | PASS. The production ladder and affine conversion use the workspace at `0x92220`. The normal exit clears the original buffers at `0x926b0–0x92720`. The initialized ladder and inversion call only non-unwinding leaves, and the enclosing provider output has applicable Rust cleanup. |
| E1b-CURVE-ABI | PASS. The four call-free leaf bodies at `0x911d0`, `0x913f0`, `0x91450`, and `0x914a0` clear private GPRs and NZCV, use no vector registers or stack, and contain no synchronous Rust unwind edges. The final native arithmetic probe passed. |

The independent automated reviewer compared 12,452 directly linked ARM64 executable bytes with the corresponding split debug symbols and checked the final unwind metadata. The reference comparisons and native erasure probes cover different properties. The approved scope is the Linux private P-384 and X25519 provider path.

### Final x86-64 re-review

The independent automated reviewer matched 12,672 linked executable bytes, correlated direct and GOT-backed calls, and inspected the final unwind table. P-384 at `0xe3590` clears both original workspace buffers on normal completion at `0xe3b80–0xe3c93` and in the landing pad at `0xe3cb1–0xe3dd4`. X25519 at `0xe4440` wipes the original workspace at `0xe4ad0–0xe4be3`. Its initialized inner ladder has no applicable synchronous unwind edge; the parent output guards have their own landing pads. The former P-384 private table and affine paths and Dalek private ladder are absent from the production call paths over the inspected scope.

The arithmetic leaf at `0xe3070` clears all 14 scratch words, its private volatile registers and flags, and the five retired ABI-save slots. The selector, exporter and scalar validator likewise clear the private working GPRs and flags. These raw leaves contain no calls or vector instructions. The separate AVX-512 job reran the packaged probe against the verified package. Findings E1b-P384-FIELD, E1b-X25519-FIELD and E1b-CURVE-ABI pass their stated normal-return and applicable synchronous Rust unwind acceptance criteria on both targets.
