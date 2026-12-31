# E1b ML-KEM SHA3-512 G finalization

**Scoped E1b PASS. Provider-wide release remains on hold.**

Candidate `e38012fc72e2329fca2f0d763dd0e2ea3de57fd7`. Baseline `91be4562d4461a839f8f06d27d6293d5feb4ceaa`. The implementing agent used the isolated clean checkout with its locked dependency graph. The independent automated reviewer separately examined exact baseline and final production ELF and debug pairs. Native production uses Rust 1.100.0 and software AES forced.

## Baseline findings

| Finding | Severity and linked evidence | Correction and acceptance |
|---|---|---|
| E1b-G-ABSORB | High. The original private SHA3-512 update returned with message-dependent SIMD values on both targets, including ARM64 loads and XORs at `0x7f694–0x7f6ac` and x86-64 portable updates at `0xba580–0xba59c`. | The provider owner bypasses the generic absorber for Linux G. The replacement writes the fixed padded block directly into the original state and clears the working GPRs. |
| E1b-G-FINAL | High. ARM64 portable finalization and the accelerated wrapper retained digest lanes in q1/q2. The x86-64 finalizer at `0x1192c0` returned with XMM1–3 live. The original state and 64-byte digest owners were wiped on their applicable Rust unwind paths. | The provider owner performs the existing borrowed Keccak permutation in one guarded state and verifies linked cleanup, preserving the FIPS 202 domain and rate. |
| E1b-G-SPLIT | High. ARM64 output copying at `0x7bda0–0x7bdac` and x86-64 copying at `0xb55ae–0xb55db` also left digest bytes in SIMD registers after the source buffers were erased. | The provider owner writes each half directly from the original state using a scalar leaf and verifies the register and state cleanup on the exact native ELFs. |

## Implementation and verification

FIPS 203 uses G as SHA3-512 in key generation, encapsulation and decapsulation. The production inputs are 32 secret bytes followed by either one public parameter byte or 32 public hash bytes. Both fit the FIPS 202 72-byte SHA3-512 rate, including domain byte `0x06` and the final `0x80` bit. On little-endian LP64 x86-64 and ARM64 Linux, two call-free, stackless leaves absorb the padded block and write the two 32-byte outputs. Both operate on one zeroizing 200-byte Rust owner and use the existing Keccak backend between them. Other configurations retain the prior digest implementation. [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)

| Gate | Result | Evidence |
|---|---|---|
| Local Rust and cross compilation | PASS | Formatting, locked offline Clippy with warnings denied, locked macOS release tests with software AES forced, and both Linux cross-release library builds passed. The stack limits passed three times each at 556 KiB hybrid, 172 KiB Child SA rekey, and 108 KiB IKE SA rekey. The root allocation fixtures passed. All 42 standalone vendored tests passed in the offline test copy, with the uncached Criterion benchmark dependency omitted. |
| Final native ARM64 | PASS | Neoverse V3 passed 59 release tests and the exact packaged G probe for both input shapes in portable and accelerated Keccak modes. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52403862862/job/162098886764) |
| Final native x86-64 and AVX-512 | PASS | AMD EPYC 9V45 passed 60 release tests and packaged G probes. The dedicated Intel Xeon 6973P-C runner confirmed AVX-512F and OS vector-state support and reran both input shapes in all three Keccak modes against the same package. [x86-64 job](https://github.com/1456055067/usg-ipe/actions/runs/52403862862/job/162098887136) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52403862862/job/162100676452) |
| Independent final re-review | PASS within G scope | The reviewer matched ELF code to split symbols, traced the production callers and confirmed original state and GPR cleanup on normal return and applicable Rust unwind. |

### Artifact identity

| Target | GNU build ID | Debug-link CRC | ELF SHA-256 | Symbols SHA-256 |
|---|---|---|---|---|
| ARM64 Linux | `c42ab359377d5c1e0ad7805ca629cdf5` | `2c408099` | `d9fe652dfbb01605e61a964324d37c0769fa02e50d37cb4ee635c41f1dfb444f` | `b0fd8ddbc51a8319c12f7f2505388a416c103f5e58d7fa0f90741fce8f7d6d98` |
| x86-64 Linux | `6915b547df211f47d805d9562e9d920a` | `c406f3da` | `fb1676e60217f2ffb94ed308a947bfab14a256739b5e46d258e518c4f452fb3b` | `7104ff26835d405721a08f3375a7998597b039878fc9350e939f1b62ca6cd69b` |

The packaged probe checks both G shapes, padded bytes, disjoint-output canaries, and working GPR erasure immediately after both leaves return. It performs the actual packaged permutation in each supported test mode and compares the concatenated halves with independent SHA3-512 known answers. Native release tests also retain the ML-KEM-768 and ML-KEM-1024 ACVP fixtures. The raw leaves have no synchronous Rust unwind edge. The applicable Rust owner cleanup is checked through the linked call-site ranges and unwind landing pads. The typed HMAC unwind fixture remains evidence for HMAC.

SC-12 destruction, SC-13 primitive behavior, SI-10 bounds, SA-11 native and independent testing, and SR-4 artifact identity are addressed within this scope. The Power of Ten screening covers fixed loop sizes, no new heap allocations and the checked native entry boundary. Statistical timing, asynchronous OS context erasure, and provider-wide sign-off remain separate. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)

## Independent ARM64 re-review

The reviewer matched 4,296 executable bytes and inspected final call-site and exception metadata. Both parameter sets' key generation, encapsulation and decapsulation paths reach the new G implementation. One `[sp, sp+200)` owner is initialized at `0xc0a0c–0xc0a2c`, borrowed by the input leaf at `0xbf32c`, through the Keccak call, and by the two-output leaf at `0xbf2fc`. The input and output leaves erase x4/x5 and x3/x4 respectively, plus NZCV. Both are stackless. The normal path zeroes all 25 state words at `0xc0a90–0xc0af0`. The post-absorb feature-initialization call at `0xc0b08` has an applicable unwind landing at `0xc0b28`, which reaches the zeroizer at `0xbffc0` for the same 25 words before resuming unwind. No separate state or digest staging was found in the reviewed path.

## Independent x86-64 re-review

The reviewer matched 8,044 executable bytes and traced the final GOT and LSDA entries. Both parameter sets' key generation, encapsulation and decapsulation reach G at `0x115c50` and the guarded implementation at `0x115f10`. The sole initialized `[rsp, rsp+200)` owner is borrowed for padding at `0x115f96`, Keccak at `0x115ff7`, and direct output splitting at `0x116006`. Each copy leaf uses RAX as its only secret working register and clears it and flags before returning. The main exit at `0x11600b–0x1160fa` clears all 25 words. The applicable post-absorb unwind calls at `0x116115` and `0x116120` route to the landing pad at `0x116144`, which passes the original owner to its 25-word erasure before unwind resumes. The matching-symbol native probe and the dedicated AVX-512 execution covered both input shapes in all three Keccak modes.

The independent reviewer approved E1b-G-ABSORB, E1b-G-FINAL and E1b-G-SPLIT on both targets. This disposition covers the production Linux G path and its applicable Rust unwind edges.
