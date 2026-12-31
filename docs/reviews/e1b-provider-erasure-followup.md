# E1b provider erasure follow-up

Release decision **HOLD**. The candidate addresses named SHA-512, HMAC, ML-KEM, and X25519 copies. The independent review found residual secret-dependent state in the classical exchange backends and ML-KEM polynomial arithmetic.

## Reviewed build

The final candidate is `98dc721e4c4566f4670c8c7f3fe372a213633c01`, built from an isolated clean checkout with the locked dependency graph. The reviewed intermediate candidate was `df4b1f225c429f6cdf50b57ef37c20e1612637be`. The previous native baseline is `0e6c936737fc73e5035ef1524c5056ddd0bb84d9`. The requested Linux assurance profile uses Rust 1.100.0, `production`, separate GNU debug files, and `-Dwarnings --cfg aes_backend="soft"`. The first checkpoint failed because its commit omitted the new SHA-512 Rust wrapper. The candidate includes that wrapper.

## Remediation

- SHA-384 and SHA-512 use tuned Linux compression leaves with fixed public control flow. The portable x86-64 leaf clears its 704-byte frame and working GPRs. An AVX2 path accelerates input loading, then uses the same scalar rounds and clears the working vector registers. The ARM64 portable leaf clears its 640-byte frame and working GPRs. The ARM64 accelerated leaf uses SHA-512 instructions, owns its working state in caller-saved vectors and clears those lanes before return. Scratch belongs to each leaf, which contains no calls or synchronous Rust unwind points. The x86-64 change replaces the previous parallel AVX2 schedule. Its throughput impact was outside the tests performed. [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
- HMAC normalization and pad construction use borrowed byte helpers on Linux. The copy and XOR loops use public lengths and clear the working byte register where applicable. The digest output copy on ARM64 also uses the borrowed helper. The guards around the original HMAC owners continue to run during synchronous Rust unwind.
- ML-KEM seed reconstruction populates the original PKE owner and borrows the rejection seed. Secret sampling writes into initialized destinations, the rejection SHAKE uses an in-place owner, and K-PKE packs the decrypted message into caller-owned scratch. The final follow-up also routes inverse NTT and subtraction into guarded caller output on portable, AVX2 and NEON paths. This reduces named copies in ML-KEM-768 and ML-KEM-1024. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- X25519 reads the original scalar a bit at a time through the existing Montgomery ladder and applies RFC 7748 clamping during that read. This removes the old by-value scalar staging. On Linux the all-zero check uses a fixed-width reduction and clears its secret working registers. Accepted output uses the borrowed scrubbed byte copy. Basepoint multiplication now uses the same ladder as peer multiplication. Its throughput impact was outside the tests performed. The test verifies the RFC 7748 Alice public key and shared secret and verifies output preservation when an all-zero result is rejected. [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1)

## Verification gates

| Gate | Result | Evidence |
|---|---|---|
| Local correctness | Pass | `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed. `cargo fmt --all --check` and forced-software-AES `cargo clippy --locked --offline --all-targets -- -D warnings` passed. |
| ARM64 macOS stack | Pass | Guarded-stack test with software AES forced passed three fresh processes each at 556 KiB for hybrid negotiation, 172 KiB for Child SA rekey, and 108 KiB for IKE SA rekey. These are verified budgets, measured by stack-cap enforcement. |
| Native ARM64 ELF | Pass | Neoverse V3 ran 57 release tests, the SHA-512 portable and accelerated probes, the linked provider including X25519 all-zero rejection, and typed HMAC unwind. Both GNU build IDs and the debug-link CRC matched. [ARM64 job](https://github.com/1456055067/usg-ipe/actions/runs/52385285439/job/162035853485) |
| Native x86-64 and AVX-512 ELF | Pass | Xeon Platinum 8573C built the package, passed 58 release tests, the YMM and ZMM probes, and typed HMAC unwind. The AMD EPYC 9V45 runner confirmed AVX-512F and OS vector-state support, verified the same packaged binaries, and repeated the linked provider checks and probes. The intermediate attempt used a VM without AVX-512F exposed. [x86-64 job](https://github.com/1456055067/usg-ipe/actions/runs/52385285439/job/162035853818) · [AVX-512 job](https://github.com/1456055067/usg-ipe/actions/runs/52385285439/job/162038906682) |
| Provider-wide normal and unwind erasure | Fail | The open findings below identify secret-derived residue beyond the patched ownership boundaries. |

The native runtime probes capture the SHA-512 leaf frame and registers immediately on return. They exercise one- and two-block known answers, an arbitrary starting state, and accelerated and portable paths. The linked provider check exercises ACVP-derived HMAC paths and typed Rust unwind through short and long keyed HMAC owners. Unwind results derived from static cleanup edges and landing pads are recorded separately from runtime checks.

### Artifact identity

| Target | GNU build ID | Debug-link CRC | ELF SHA-256 | Debug SHA-256 |
|---|---|---|---|---|
| ARM64 Linux | `f962e0a5a392a330a4e4732d87b9d32d` | `9f2c3555` | `dcfba860dc0fcfeb26cc94e8ad50e2507d5ba8f536a710e7461554f09b990194` | `3a00d0bbd3dd01cf01df871dd439ac5bce76d68532172b1317fce0b25d641ea9` |
| x86-64 Linux | `7ccd686bc905a78e463f4fb348a6e1a3` | `9ed1cf48` | `64be247c84e14cc137e7f8ac031d78969e82ba1a964bbdce61273b75d1b27618` | `f86537ce871142ab72da74733f321c5374e7c9fc288a064c16f2896efafbe572` |

## Independent re-review

The read-only automated reviewer was separate from the author. For final ARM64 it verified the ELF and debug file pairing and correlated 28,672 bytes across the inspected bodies, including some overlapping leaves. It traced the guarded X25519 output through success, rejection, and unwind cleanup, and the ML-KEM inverse and subtraction results into the original guarded destinations for both parameter sets. On final x86-64 it independently matched 41,036 scoped executable bytes and inspected the relevant unwind-table entries. It traced the same X25519 and ML-KEM original owners, the HMAC copy and pad helpers, the ML-KEM SHAKE and CBD owners, and the x86-64 SHA-512 scratch wipe. The independent result passes these scoped fixes on both architectures and holds the provider-wide gate.

## Provider inventory

| Provider paths | Evidence carried into this review |
|---|---|
| HMAC-SHA-384/512 | New compression and byte-transfer evidence plus native typed unwind of short- and long-key owners. Registers or copies in callers require their own evidence. |
| AES-256-GCM | Earlier [constructor](e1b-aead-constructors.md), [software AES](e1b-software-aes.md), and [CTR](e1b-ctr-register-erasure.md) re-reviews apply to those unchanged source scopes. The final runtime test forces software AES. |
| ChaCha20-Poly1305 | Earlier [Poly1305 constructor review](e1b-aead-constructors.md) and the final linked encrypt/decrypt checks. |
| ML-KEM-768/1024 | New seed, SHAKE, CBD and decrypted-output changes. Independent machine-code tracing distinguishes their original owners from lower-level polynomial arithmetic. |
| P-384 and X25519 | New X25519 scalar and result boundaries. P-384 conversion and multiplication and X25519 ladder working state remain open. |
| ML-DSA-65/87 and SLH-DSA-SHA2-256s | Earlier [secret-owner review](e1b-signing-workspaces.md), [ML-DSA hint review](e1b-ml-dsa-hint-registers.md), [SHA-256 review](e1b-sha256-backends.md), and [Keccak review](e1b-keccak-backends.md), plus final linked sign/verify. |
| NAT detection | SHA-1 processes the RFC 7296 SPI and address/port tuple. This path carries public inputs. |

## Open findings

| Finding | Location and observed behavior | Corrective work and acceptance |
|---|---|---|
| E1b-P384, High | On the native baseline, the ARM64 dependency ECDH implementation retains the final affine X at `sp+0x98`. On x86-64 it retains a scalar at `rsp+0x10…0x3f` and final affine X at `rsp+0x5c0…0x5ef`. The final ARM64 ECDH body at `0x8b088` also retains canonical lane output at `sp+0x190`. On final x86-64 the affine X at `rsp+0x5e0` survives the return at `0xbc6e4`. The provider-level guard covers its own scalar and shared output. | Crypto provider owner must eliminate or wipe backend scalar, projective and affine working copies. Review ordinary and synchronous unwind cleanup in both linked ELFs. |
| E1b-X25519-LADDER, High | The independent baseline review found secret-derived projective and field state in the dependency’s Montgomery ladder and affine conversion. Borrowed scalar input addresses the scalar copy boundary. The final ARM64 ladder body at `0xdb524` retires its frame at `0xdbf08` with projective intermediates still present. On final x86-64, coordinates at `rsp+0x300/+0x310/+0x320` survive the frame teardown at `0x13bd32`. | Crypto provider owner must cover ladder and inversion working state and review ordinary and synchronous unwind cleanup on both architectures. |
| E1b-MLKEM-ARITHMETIC, High | The independent intermediate review found plaintext-dependent polynomial results at `rsp+0xd18` on x86-64 and `sp+0x1300` on ARM64 outside the original wrapper guards. The final candidate routes these results to guarded output. In the final ARM64 NEON inverse body at `0xc8ee8`, compiler spills below the two guarded owners survive at `sp+0xc0`, `+0xd0`, and `+0x150/+0x160`. On final x86-64, the AVX2 inverse body at `0x11e200` leaves `rsp+0x20…+0x11f` and the low lanes after `vzeroupper`. ARM64 seed reconstruction also stages forward NTT results in raw temporary slots before transfer to the owning key. | Crypto provider owner must inventory the transitive arithmetic spills and registers in the linked machine code. Repeat ACVP checks and inspect both parameter sets through ordinary and unwind paths. |
| E1b-TRANSITIVE-COVERAGE, Evidence gap | The historical AEAD, SHA-256, Keccak, and signing reports cover specific constructors, rounds, and ownership boundaries. Whole-provider coverage of compiler temporaries and asynchronous interruption still needs separate evidence. | Provider and CI owners must enumerate reachable production secret-working paths and document matching-symbol normal and unwind evidence for each. |

The applicable control crosswalk remains SC-12 for destruction, SC-13 for approved primitives and known answers, SI-10 for buffer validation, SA-11 for native and independent engineering tests, and SR-4 for source-to-binary traceability. The review applies bounded loops, checked lengths, explicit owner lifetimes and production instruction inspection. [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)
