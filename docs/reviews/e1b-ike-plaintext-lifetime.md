# E1b protected IKE plaintext cleanup

**Release decision · HOLD**

Codex implemented E1b-IKE-PLAINTEXT-LIFETIME at isolated private CI commit `564e3174abba9832b07714f4281d1a303515e352`, tree `0fa6feef176f18323142e457c00daaba56ad0ba0`, based on `4750727`. The development checkout retains earlier changes. [Baseline finding](e1b-after-auth-key-retirement.md) · [Native CI run](https://github.com/1456055067/usg-ipe/actions/runs/52639935320)

**E1b-IKE-PLAINTEXT-LIFETIME · Medium.** Unfragmented SK and reassembled SKF plaintext previously lost their wiping owner during protected dispatch. A provider unwind freed the original buffer without wiping it. Outbound plaintext also survived sealing, and a provider panic could leave plaintext in staging. The fix moves the wiping owner through open, reassembly and dispatch and returns the cleared allocation to the peer on ordinary return. An unwind wipes before deallocation. A staged packet guard wipes the original output span on a returned error or unwind and commits only after a successful seal. The encrypted flight remains the source for retransmission.

Outbound plaintext is cleared after sealing except for a successful IKE_INTERMEDIATE exchange, where IntAuth still needs it. The intermediate path keeps the owner guarded across KEX and transcript recording and clears it before the next key-generation step. [IKE FSM](../../src/ike_fsm.rs)

| Gate | Result | Evidence |
|---|---|---|
| Local build | PASS | `cargo fmt --all --check`, Rustfmt for the linked fixture and host, shell syntax check, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 68 passed and one guarded stack fixture was ignored by default. |
| Forced software macOS stack checks | PASS | Effective budgets remained 556 KiB for hybrid negotiation, 172 KiB for Child rekey and 108 KiB for IKE rekey. |
| Native linked fixture | PASS | Both native jobs passed SK/SKF seal and dispatch on success, returned error and caught unwind for both AEADs. Encrypted retransmissions matched the original flight byte for byte. The linked host also verified allocation-free negotiation, both rekeys and Child rejection. |
| Independent linked erasure review | PASS within scope | Read-only automated reviewer `post_kex_priority` verified both final artifact pairs, decoded the applicable unwind tables and traced the original plaintext allocation wipes. |
| Provider-wide release | HOLD | This closes the reviewed IKE plaintext lifetime finding. |

The first native attempt stopped at a fixture compile error caused by a `Debug` bound on the action type. The final fixture matches the typed panic directly. Both accepted jobs ran Linux `7.0.0-1020-azure` with Rust 1.100.0. The x86 job confirmed AVX-512F and OS vector state. All four ELF/debug pairs matched by GNU build ID and debug-link CRC, and all eight SHA-256 digests matched the native logs.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52639935320/job/162898947040) | `50895337fac0775932f9edcb555f49f8` · `51bbab11` | `17b0c13fab94791f06b0f85d6e851623` · `ce3f02cf` |
| [AVX-512 EPYC 9V74](https://github.com/1456055067/usg-ipe/actions/runs/52639935320/job/162898947343) | `a05d3e0ef60365526b18c8fcacbaaf44` · `0d9be589` | `f3269aebab4c5deacac504c1bf0edaad` · `e29718ae` |

| Linked cleanup | ARM64 | AVX-512 |
|---|---|---|
| Protected dispatch unwind | Call `0x52688` lands at `0x52dd0` and invokes the wiping vector destructor. | Call `0x84665` lands at `0x84d8c` and invokes the wiping vector destructor. |
| Seal staging unwind | AEAD call landings invoke original packet wipe at `0x4d3ac`. | AEAD call landings invoke original packet wipe at `0x7db36`. |
| Outbound plaintext on ordinary return and unwind | Original vector wipe at `0x4e6c0` and `0x4e874`. | Original vector wipe at `0x7f80f` and `0x7faab`. |
| IKE_INTERMEDIATE last use | Record at `0x543f0`, then original request wipe beginning at `0x5440c`. | Record at `0x86c9e`, then original request wipe beginning at `0x86cba`. |

The reviewer found that each dispatch destructor wipes the original vector before deallocation, including spare capacity. The fixture verifies ciphertext retransmission after successful seal. Successful outbound plaintext erasure and the IKE_INTERMEDIATE last-use boundary are established by matching-symbol instruction inspection.

The linked fixture covers AES-256-GCM and ChaCha20-Poly1305 with SK and SKF. It verifies exact encrypted retransmission after successful seal, reads the original staged and opened ranges for ordinary error or return as applicable, and checks the opened bytes immediately before free during a caught verify unwind. The fixture uses synthetic identities and logs verdicts only. Allocation counts apply to the normal exchange and supported return-error paths. The unwind fixture checks cleanup and then drops the peer.

RFC 7383 fragmentation and RFC 9242 transcript behavior are covered by the existing linked hybrid lifecycle and the added SK/SKF fixture. Selected evidence maps to SC-8 for confidential packet handling, SA-11 for fault and lifecycle tests, and SR-4 for linked artifact identity. Relevant Power of Ten checks cover bounded scratch and allocation before negotiation.
