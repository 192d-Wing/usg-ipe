# Provider-wide E1b after SK and SKF plaintext cleanup

**Release decision · HOLD.** The next blocker is ESP packet-buffer cleanup when the AEAD provider unwinds.

Codex reviewed clean CI commit `564e3174abba9832b07714f4281d1a303515e352`, tree `0fa6feef176f18323142e457c00daaba56ad0ba0`. The prior native ARM64 and AVX-512 Linux packages used Rust 1.100.0. The development workspace retains earlier changes. This review changed no production code and ran no new native CI. [Native package identities](e1b-ike-plaintext-lifetime.md)

**E1b-ESP-PLAINTEXT-UNWIND · Medium.** `Plane::protect_into` copies the inner IP packet into the output before invoking the provider. The ordinary error path wipes the used range. If the provider panics before encryption, the range remains populated when the caller catches the unwind. `Plane::unprotect_into` similarly wipes an ordinary authentication or validation error. If the provider panics after writing authenticated plaintext, that plaintext remains in the caller buffer. The vector-returning wrappers use plain vectors that can be freed during the unwind without a wipe. This finding is about confidential inner packets. No key spill was established. [ESP output paths](../../src/esp_dataplane.rs#L447)

A temporary local Rust witness used a synthetic IP packet and an authorized test provider on ARM64 macOS. It observed the original packet still present in caller storage after injected unwinds immediately before seal and immediately after successful open. It reproduced both directions with AES-256-GCM and ChaCha20-Poly1305 and explicit and implicit IVs. The temporary test was removed after verification.

Independent read-only reviewer `post_kex_priority` traced the same defect in the exact linked native host. The ARM64 caller-buffer AEAD calls at `0x2a6bc` and `0x2aacc` have ordinary-error wipes without unwind cleanup. The AVX-512 equivalents are `0x44650` and `0x44ab2`. For the owned wrappers, the unwind paths free the original allocation without wiping at ARM64 `0x2b720` and `0x2ba40`, and at AVX-512 `0x456f2` and `0x45a77`. The separately linked `Sa::crypt` cleans its own nonce scratch on unwind. The native CI run that supplied these artifacts did not inject an ESP provider fault.

The ESP owner should guard the used output region from the first write until successful publication and wipe it on error or unwind. Give the allocating wrappers wiping ownership until a successful transfer to the caller. Verify both AEADs and IV modes on matching-symbol ARM64 and AVX-512 Linux. Exercise success, tag and validation rejection, provider error, and typed unwind before seal and after real open. Check caller memory or before-free erasure, zero allocations on the caller-buffer path, unchanged nonce consumption on failed seal, and no replay commitment before a successful open and validation. Obtain independent remediation re-review.

| Gate | Result | Evidence |
|---|---|---|
| Protected IKE plaintext | PASS within scope | [Prior independent native re-review](e1b-ike-plaintext-lifetime.md) |
| Local pinned build | PASS | `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. 68 passed and one guarded stack fixture was ignored by default. |
| ESP caller-buffer and owned unwind cleanup | FAIL | Local synthetic fault witness confirms retained caller plaintext. Independent matching-symbol inspection confirms missing unwind wipes and direct free for the owned wrappers. Native fault injection and remediation are pending. |
| Provider-wide E1b | BLOCKED | The ESP packet-buffer finding remains open. |

The selected crosswalk covers SC-8 for confidential packet handling, SA-11 for failure and lifecycle tests, and SR-4 for linked artifact identity. Relevant Power of Ten checks cover scratch lifetime, error handling and allocation before packet processing.
