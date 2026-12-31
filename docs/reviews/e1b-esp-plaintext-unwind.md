# E1b ESP plaintext cleanup on provider unwind

**Release decision · HOLD**

Codex implemented the fix at isolated private CI commit `2c2b0faf055c47c9cef844b6197e285ae35108a2`, tree `8965ca91d198cd800bd6a1b1ccb4a9889380aea8`, based on `564e317`. [Baseline finding](e1b-after-ike-plaintext-lifetime.md) · [Native CI](https://github.com/1456055067/usg-ipe/actions/runs/52644326007)

**E1b-ESP-PLAINTEXT-UNWIND · Medium.** ESP previously wiped caller storage on a returned error but could leave outbound or inbound inner IP bytes there after provider unwind. The allocating wrappers could free those bytes without a wipe. A packet guard now covers the exact output region throughout seal and open, including inbound authentication and validation. It publishes on success and wipes on alternate exits. The allocating wrappers additionally own wiping vectors until successful transfer. Pre-output errors leave caller storage alone, and the caller owns successfully returned plaintext. [ESP implementation](../../src/esp_dataplane.rs)

Outbound sequence and byte accounting still occur before provider seal. A failure consumes the sequence number. Inbound replay advances after authentication and inner packet validation. The tests retry the same inbound sequence after a provider fault or tag rejection, then verify replay rejection once that sequence succeeds. Both AEADs and IV modes are exercised. [Native fixture](../../ci/esp_scratch.rs)

| Gate | Result | Evidence |
|---|---|---|
| Local build | PASS | `cargo fmt --all --check`, Rustfmt checks on the host and fixture, shell syntax check, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 68 passed and the guarded stack fixture was ignored by default. |
| Local forced software stack regression | PASS | Guarded hybrid setup, Child rekey and IKE rekey passed the existing effective 556, 172 and 108 KiB budgets. |
| Native linked fixture | PASS | Both AEADs and IV modes passed for caller and owned output. Both runners verified the original buffer wipes, nonce consumption, retry and replay handling, and zero allocations on the measured caller-buffer paths. |
| Independent linked erasure review | PASS within scope | Read-only automated reviewer `post_kex_priority` matched the host and provider symbols, independently verified the artifact digests, and traced physical erasure and sequence ordering. |
| Provider-wide release | HOLD | This scoped sign-off closes ESP packet-owner cleanup. |

Both runners used Rust 1.100.0 and Linux `7.0.0-1020-azure`. The x86 runner confirmed AVX-512F and OS vector state. All four executable/debug pairs matched by GNU build ID and debug-link CRC. All eight SHA-256 digests matched the job logs.

| Native job | Host build ID and debug CRC | Provider build ID and debug CRC |
|---|---|---|
| [ARM64 Neoverse-N2](https://github.com/1456055067/usg-ipe/actions/runs/52644326007/job/162913647288) | `4bb43a9b76e83ce5a6f09922e17f94a7` · `3219f474` | `916e5abce86d132ef55d0ee3ceb739e8` · `14460974` |
| [AVX-512 EPYC 9V45](https://github.com/1456055067/usg-ipe/actions/runs/52644326007/job/162913646913) | `7034d57aad88b3a7231bc59b8a379bf6` · `f16a92a3` | `23ca69edc269ef1cbabc68c35d115836` · `dec1f5d3` |

## Independent instruction review

| Path | ARM64 | AVX-512 |
|---|---|---|
| Caller-owned seal/open unwind | Host landings invoke the original slice guard at `0x1ec84` and `0x1efcc`. Provider guard at `0x69278` wipes that exact slice. | Host landings invoke the guard at `0x355d8` and `0x35976`. Provider guard at `0xa7c60` wipes that exact slice. |
| Allocating seal/open unwind | Host landings invoke the wiping vector drop at `0x1f3b4` and `0x1f524`. | Host landings invoke the wiping vector drop at `0x35d97` and `0x35f39`. |
| Sequence and replay ordering | Host stores TX sequence at `0x1ea5c` before AEAD. RX wipes the unused tail at `0x1ef10` after validation and commits replay at `0x1ef48`–`0x1ef60`. | Host stores TX sequence at `0x35364` before AEAD. RX wipes the unused tail at `0x358bb` after validation and commits replay at `0x358f7`–`0x35905`. |

The separately linked monomorphizations using bundled RustCrypto also invoke the same packet and vector guards. Native fault injection exercised the pluggable provider paths in both packet directions.

The native fixture injects a returned error or typed unwind before seal or after a real authenticated open. It observes the original caller-owned range after failure and the original owned range immediately before free. The fixture checks zero allocations during normal and returned-error caller-buffer operations. Panic runtime allocation and the allocating convenience APIs are outside that allocation count.

Selected engineering evidence maps to SC-8 for confidential packet handling, SA-11 for fault and lifecycle testing and SR-4 for artifact identity. ESP replay, explicit IV and implicit IV behavior follow the existing RFC 4303, RFC 4106, RFC 7634 and RFC 8750 profile.
