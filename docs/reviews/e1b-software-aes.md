# E1b software AES bitslice and S-box erasure

**Provider-wide release decision · HOLD**

## Scope and build identity

Assessment date 2026-12-28 UTC. The implementation snapshot is `95b2ee7a2089fa711c26a4762ba160fe75201e3d`, tree `c625c8c0c3a04e80c51d99b96ebaf9eda42982aa`. The comparison baseline is `fb52e94472f911601bb0743f991551af1a2ff122`. The scoped provider uses software AES-256 encryption for both opening and sealing AES-GCM. This assessment covers key expansion, the zero-block GHASH setup, and the single-block and four-block encryption paths. Both native ELF builds use Rust 1.100.0, the locked dependencies, the production profile, and `--cfg aes_backend="soft"`. The diagnostic linked against each packaged ELF requires the provider to report software dispatch. The same x86-64 ELF is then loaded on an AVX-512F machine with OS vector-state support. [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52263493762) · [Constructor baseline](e1b-aead-constructors.md)

Key expansion borrows two 16-byte slices from the caller's key. The bit permutations, S-box boolean circuit and MixColumns arithmetic use fixed working buffers with volatile stores and `Drop` cleanup. The parallel backend keeps its expanded round schedule in one borrowed, guarded buffer. The inverse bitslice writes directly to the consumer's output, including the GHASH subkey block and the counter-mode batch. The AES-GCM owner has a separate call frame, which preserves the prior measured hybrid-negotiation stack budget. The underlying AES and GCM algorithms are unchanged. [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) · [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)

## Functional and stack verification

- Default and forced-software release tests passed locally with 49 tests each. One stack test is normally ignored because each overflow aborts its process. Formatting, warnings-denied Clippy and the forced-software CAVP checks passed. The CAVP fixtures test complete ciphertext and tags and decrypt against known plaintext. The standalone vendored cipher tests also passed with software AES forced, covering AES-128, AES-192 and AES-256 encryption and decryption and FIPS 197 round fixtures.
- The linked native fixture compares complete AES-256-GCM ciphertext and tag for 69 bytes against black-box OpenSSL output, then checks recovery and rejection of a tampered tag. Four blocks exercise the batch path and the last five bytes exercise the remainder. OpenSSL is only a source of the expected test output and adds no runtime or build dependency.
- Three fresh ARM64 macOS worker processes per phase passed effective stack budgets of 556 KiB for hybrid negotiation, 172 KiB for Child SA rekey and 108 KiB for IKE SA rekey with the fallback forced. A preliminary forced-software revision needed 604 KiB for the hybrid phase. Keeping the keyed AES-GCM scope out of its caller's frame restored the prior 556 KiB pass.
- The release-test unwind fixture injects a typed panic after use of the scoped cipher. Inspection of the exact ELF covers the initialized scratch owners and applicable cleanup landing pads. Leaf circuits without calls that can unwind clear their scratch before returning.

## Native machine-code evidence

| Target | Linked execution and paired symbols |
| --- | --- |
| ARM64 Linux | Neoverse-V3 executed the forced-software provider. All 49 release tests passed, including the unwind fixture. ELF SHA-256 `897daf5ef4fbc5f1335550191fe8d60ddbd73ffeba45d8c7d5a3a505cde30f25`, debug SHA-256 `dd03e82a9e2f89742519ff9ff3b91c3986962c230972b0598eb5c46a7cbcd464`, shared build ID `d472e611bdd0085eb811213cbddcf745` and debug-link CRC `a5a800da`. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52263493762/job/161622849974) |
| x86-64 Linux with AVX-512F | AMD EPYC 9V45 confirmed AVX-512F and OS vector-state support and loaded the same forced-software ELF as the packaging job. All 50 native release tests passed, including the unwind fixture. ELF SHA-256 `081bd654dab40ff4cdbfd0101273559be210f1d4e439e276d2b0541739ac6871`, debug SHA-256 `4ed68924ae84f8bf4eb244537818bbeb8b64b2efd68815eecd36a67eead9b522`, shared build ID `b6422cea32d4e86dd605e60459df44b3` and debug-link CRC `7f9fb101`. [Packaging and tests](https://github.com/1456055067/usg-ipe/actions/runs/52263493762/job/161622850372) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52263493762/job/161624657214) |

All four manifest entries matched for each package. The ELF and debug files shared the same GNU build ID, and the debug-link CRC matched the actual debug file. Dependency resolution pointed to the packaged ELF in all three jobs. The manual dispatch omits the push-only provenance job. The default push workflow reports that GitHub's attestation storage is unavailable for this user-owned private repository.

## Independent re-review

Read-only automated reviewer `e1b_soft_aes_review` independently compared the forward and inverse S-box and MixColumns operations against the baseline, reproduced the OpenSSL output, verified artifact identity and matched disassembly against the executable segments.

On ARM64 the reviewer matched 17,196 executable bytes. The two forward S-boxes write exactly 121 guarded slots. The u16 landing pad at `0x1144f4` reaches the same 121-word destructor at `0x112ff8` as the normal return. The u64 landing pad at `0x6fb58` does the same through `0x6e3d0`. Each forward MixColumns variant wipes all 16 slots before returning. The scalar and parallel round-state guards clear on both exits, including the landing pads at `0x111fb8` and `0x6fe10`. The u64 bitslice conversion has eight guarded input-word stores and clears them on both paths. The key-schedule store at `0x112158` contains a public permutation mask.

On x86-64 the reviewer matched 22,312 executable bytes. The u16 S-box panic site `0x193749` reaches cleanup at `0x193751`, and the u64 site `0xf63b7` reaches cleanup at `0xf63bf`. Both normal and unwind paths wipe all 121 slots for the corresponding word size. The eight forward MixColumns variants write and clear exactly 16 slots each. The scalar and parallel round states clear through their normal and landing-pad cleanup. Representative call and landing-pad pairs are `0x190a30` to `0x190a74` and `0xebdb5` to `0xebe0a`. Widened-key cleanup covers the original storage on both exits, including the landing pad at `0xb2364`. The scalar key schedule and inverse conversion have no additional stack copies. The u64 input conversion has three additional stack copies of public GCM counter words at `rsp+8`, `rsp+0x58` and `rsp+0x60`.

## Disposition

| Finding | Severity and disposition |
| --- | --- |
| Software AES key bitslice and S-box stack spills | High, resolved in the reviewed AES-GCM provider builds. The native ELF review traced the raw-key bitslice, both forward S-box word sizes, round state, inverse bitslice and widened key. Cryptographic provider ownership remains responsible for preserving this evidence when the compiler, profile or targets change. |
| Software AES-GCM CTR keystream and register residues | High, open. The CTR layer retains a 64-byte batch of generated keystream at `rsp+0x60..0x9f` on x86-64 and `x29−144..−81` on ARM64. Software MixColumns also returns with result-derived registers live, including RCX/RAX at `0xe396d` and x8/x11 at `0x6ead8`. The native checks establish cleanup of the reviewed memory slots. A provider-wide erasure claim still requires CTR scratch and register cleanup evidence. |

The selected assurance crosswalk covers SC-12 for destruction of keyed state, SC-13 for primitive correctness, SA-11 for independent review and tests, and SR-4 for artifact identity. This is scoped technical evidence for those controls. The Power of Ten checks cover fixed bounds, explicit workspace ownership and warnings-denied builds. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) · [Power of Ten](https://doi.org/10.1109/MC.2006.212)
