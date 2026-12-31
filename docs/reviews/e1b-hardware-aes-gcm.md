# E1b hardware AES-256-GCM and GHASH

**Release decision remains HOLD.** Independent re-review passed for the hardware AES-256-GCM packet path and associated GHASH state on native ARM64 and AVX-512 x86-64 Linux. The provider-wide coverage gate remains open.

## Scope and snapshot

Assessment date 2026-12-29 UTC. Codex implemented candidate `8c45a750da3f30bdd267e86d3d9e8907e91ad1b7` (tree `079e869bd583101b0cf9c0ddae31afc14c6f1140`) in the existing isolated CI checkout. The baseline is `e38012fc72e2329fca2f0d763dd0e2ea3de57fd7`. Native builds use Rust 1.100.0, the locked dependency graph, the production profile and default hardware dispatch with `RUSTFLAGS=-Dwarnings`. The local workspace contains prior edits. The baseline and candidate were built by the existing Linux assurance workflow. [Baseline run](https://github.com/1456055067/usg-ipe/actions/runs/52415617644) · [Candidate run](https://github.com/1456055067/usg-ipe/actions/runs/52417035490)

The reviewed entry point is `RustCrypto::aead_with_key_bytes` with a 256-bit AES key, 96-bit nonce and 128-bit tag. The key is borrowed from its caller, AES and GHASH initialize scoped owners, GHASH authenticates ciphertext before decryption, and CTR writes into the caller's packet. The branch on tag equality retains the existing constant-time comparison. In-place and disjoint buffers are exercised by the CAVP and buffer tests. The protocol, negotiation, and wire format were outside the change. [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [RFC 8452 Appendix A](https://www.rfc-editor.org/rfc/rfc8452#appendix-A)

## Findings and fixes

| Finding | Confirmed evidence and impact | Remediation and acceptance |
|---|---|---|
| E1b-GHASH-OWNER, high | Both native baseline ELFs copied the keyed GHASH state twice and wiped only the actual owner. Hardware block updates also returned their accumulator via an unwiped hidden stack slot. The PMULL and PCLMUL leaves returned with keyed vectors live. ARM64 also retained a GHASH key lane in x18 after encoding. | The provider owner copies directly into one guarded GHASH owner, updates the accumulator by reference, finalizes into the guarded tag buffer, clears hardware scratch vectors and uses fixed registers with explicit erasure for the ARM64 GHASH key conversion. Acceptance requires linked normal and applicable unwind checks plus the packaged hardware fixture. |
| E1b-VAES-SCHEDULE, high | The x86 baseline materialized widened key schedules and passed the original schedule through an array mapping temporary. These slots could retain expanded keys. | Both VAES backends borrow the original schedule and broadcast one key at a time. Acceptance requires confirming the target instructions and the absence of transient expanded-key table stores in the linked path. |
| E1b-VAES-RESULT and E1b-CTR-PACKET-COPY, high | The first candidate's x86 production-profile disassembly exposed a VAES final-round array containing keystream and separate CTR XOR input/output arrays containing packet plaintext. Wiping the designated keystream owner left those copies behind. | VAES stores each last-round vector directly into the output owner. CTR uses the existing byte-buffer XOR for direct writes. Acceptance requires confirming the original scratch wipe, direct stores and final register cleanup in the native ELF, on both normal return and applicable unwind. |

## Verification

| Gate | Status | Evidence |
|---|---|---|
| Local Rust and algorithm checks | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` and `git diff --check e38012f..HEAD` passed. Locked Clippy and release tests also passed with software AES forced. CAVP compares expected ciphertext and tag, opens it, and exercises rejection. The typed AEAD and CTR unwind fixtures exercise unwinding with initialized owners. |
| ARM64 macOS stack regression check | PASS | Effective forced-software stack budgets of 556 KiB hybrid, 172 KiB Child SA rekey and 108 KiB IKE SA rekey each passed in three fresh processes. The OS-adjusted effective capacities come from the guarded stack fixture. |
| Linux cross-linked production preview | PASS within preview scope | Both targets linked with the production profile. The local Zig preview emitted a link-driver deprecation warning and ARM64 used a compatibility wrapper for a linker flag. Native artifact review uses the CI packages. |
| Native ARM64 and matching ELF review | PASS within reviewed scope | Neoverse-V3 exercised the packaged provider with hardware AES and GHASH asserted. Independent linked code and landing-pad inspection verified scoped erasure. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52417035490/job/162143167871) |
| Native x86-64 and AVX-512 execution | PASS | Both x86-64 runners exercised the same packaged ELF with hardware AES and GHASH required. The dedicated Intel Xeon 6975P-C runner additionally checked VAES, AVX-512F and OS vector state. The 1,041-byte fixture covers a VAES-512 batch and both tails, checks an independently generated expected tag, checks that a rejected tag preserves the packet, and verifies opening. [Packaging job](https://github.com/1456055067/usg-ipe/actions/runs/52417035490/job/162143168275) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52417035490/job/162145242041) |
| Independent x86-64 matching ELF review | PASS within reviewed scope | The reviewer matched the native ELF and symbols and verified scoped normal, rejection and applicable unwind erasure. VAES-256 and AES-NI batch cleanup were inspected in the ELF. The dedicated runtime run selected VAES-512, with AES-NI for scalar tails. |
| Provider-wide E1b | BLOCKED | Independent matching-artifact coverage is still required for other reachable provider scopes. [Provider follow-up](e1b-provider-erasure-followup.md#open-findings) |

SC-12 covers destruction of scoped AES, GHASH and CTR owners. SC-13 and SI-10 cover known-answer behavior, bounded packet processing and tag rejection. SA-11 and SR-4 cover independent examination, native execution and artifact identity. The Power of Ten screening covers fixed key and block sizes, packet-bounded loops, no new allocation, and architectures gated before entering unsafe instruction paths. This is a scoped implementation assessment. Statistical timing, asynchronous interruption and system control assessment remain open. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)

## Independent re-review

Read-only automated reviewer `hardware_ghash_review` independently downloaded the native packages, verified the SHA-256 manifest, paired the ELF and split symbols with the GNU build ID and debug-link CRC, and traced linked machine code and exception tables. The review used `llvm-objdump -d --demangle`, `llvm-readelf -n`, SHA-256 manifest verification, debug-link CRC recomputation, and FDE/LSDA decoding. Native execution tests cover normal seal/open and authentication rejection. The exact production unwind disposition comes from linked call-site and landing-pad inspection, supplemented by the separate typed unwind fixtures in the native release suites.

### ARM64 Linux

The final pair has GNU build ID `114553f5e24c044fe5fad6246b7bf0a3` and CRC `773d4101`. ELF SHA-256 is `8cd0ae7d8ddbd465c8fecf82fdf3e946a1e7e40608a2f56fec6a88a80ad7e571`. Symbol SHA-256 is `707532bb15c4ae41d5931c3caec9257ba942063126c3eb6f8c36ec6e9979d09c`.

The reviewer verified one keyed GHASH workspace in `compute_tag` at `0x8c038`, the normal wipes at `0x8c158`–`0x8c16c`, and the landing-pad wipe at `0x8c198`–`0x8c1a8`. GHASH key encoding at `0xe4830` wipes x9–x12 and avoids x18. The three PMULL leaves store directly to their owners and clear working vectors. AES schedule and batch code write to their owners. CTR at `0x6a124` writes directly to the packet, clears guarded parallel and tail scratch and scrubs registers on return and unwind. Authentication rejection skips CTR and shares tag and mask cleanup. The outer guard scrubs on normal return and applicable synchronous Rust unwind, including register residue from the internal calls.

### x86-64 Linux

The final pair has GNU build ID `73901222a7c98fb6a90d07d5c7f5167c` and CRC `567b153d`. ELF SHA-256 is `e500b4bac50f877e82e0436b606794c6b560f5f4fb1a86afa19c661e15058b12`. Symbol SHA-256 is `9481252f0013bc1fa767810aad9944037491be663df323d978dea5fed1355c6f`.

The reviewer traced direct destination stores in the VAES-256, VAES-512 and AES-NI batch leaves at `0xc5110`, `0xc56d0` and `0xc5db0`. The VAES-512 CTR path writes packet XOR results directly and wipes its 1,024-byte keystream owner and 16-byte tail owner. GHASH `compute_tag` at `0xd13f0` has one workspace, wiped normally at `0xd1523`–`0xd1554` and on the linked unwind edge at `0xd1575`–`0xd15a6`. The PCLMUL leaves write into the original owners and execute `vzeroall`. Tag rejection skips CTR and joins mask and expected-tag cleanup. The final register clear is reached after memory cleanup at `0xcbf14` on normal return and at `0xcbf2c` on unwind, including ZMM16–31 and the opmask registers in AVX-512 mode.
