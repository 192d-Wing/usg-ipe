# E1b signing key expansion panic assessment

**Decision: BLOCKED for a literal dynamic inner-unwind witness; release HOLD.**

## Scope and snapshot

This is a read-only assessment of the clean CI candidate `14dd47579e22329342bbbe9fde80f8607c954b0b` (tree `b9f91e8f600375b7498d3257fa957d29ec8a75fe`), separate from the dirty main checkout. The production artifact is the linked Rust provider and reference host in [ordinary CI run 52907006852](https://github.com/1456055067/usg-ipe/actions/runs/52907006852), attempt 2. Its matching-symbol x86-64 and ARM64 packages have 37/37 verified checksums; the provider SHA-256 digests are `8d99ce9d794c260438d07d2026d7d384df281838394abe65b3b1b9c0c5d2a1cf` and `544f3a360b016eeacab0b0211483c7c5838452a8421ba676dff5b8df893a0395`, respectively. Both builds record Rust 1.100.0, LLVM 23.1.5, production profile and `RUSTFLAGS=-Dwarnings`. The earlier [gap remediation report](e1b-gap-remediation-14dd475.md) has the complete CI and test record.

## Entry points, ownership and observed boundary

`RustCrypto::signing_key_into` uses a borrowed caller-owned `Secret` with `ResetOnDrop` (`src/crypto.rs:667-695`). On error or unwind before commit, the guard resets the caller's slot. The existing native CI fixture injects a partial `getrandom` read followed by EIO and observes the original slot being cleared for ML-DSA-65/87 and SLH-DSA-SHA2-256s. This failure occurs **before** key expansion.

For ML-DSA, `ExpandedSigningKey::with_seed` constructs a scoped key, calls `populate`, then invokes the caller closure (`vendor/ml-dsa-0.1.3/src/signing/scoped.rs:18-37`). The expanded owner has a wiping `Drop` (`signing.rs:675-693`); temporary expansion buffers use guarded storage. A callback panic therefore exercises a later boundary. For SLH-DSA, `public_key_from_seeds` initializes a scoped `SigningKey`, loads private seeds, and derives the root (`vendor/slh-dsa-0.2.0/src/signing_key.rs:132-151`); its `Drop` wipes both private seeds (`signing_key.rs:90-98`). A WOTS private chain uses a guarded temporary (`wots.rs:92-109`).

The reviewed production calls do not accept an inner callback. ML-DSA sampling and matrix dimensions derive from fixed ML-DSA-65/87 parameters. SLH-DSA-SHA2-256s uses fixed `N=32`, WOTS length 67 and XMSS height 8; the inspected conversion and chain checks have fixed satisfied bounds (`wots.rs:84-125`, `xmss.rs:81-101`, `hashes/sha2.rs:437-448`). Fixed SHA-256 width and leaf length also satisfy inspected checks (`hashes/sha2.rs:49-55,292-304`). This is a source-level argument for unreachable ordinary input-driven inner panics, **not** an exhaustive compiler or machine-code proof. Stack overflow and allocation failure terminate the process rather than providing a caught Rust unwind witness.

## Gate matrix

| Check | Result | Evidence limit |
| --- | --- | --- |
| Partial-entropy error and original owner erasure | PASS | Native ARM64 and qualified AVX-512 CI fixture, prior report. |
| Panic after ML-DSA expansion | PASS, scoped | Existing callback-panic evidence; it does not run inside `populate`. |
| Catchable panic inside unmodified production expansion | BLOCKED | No reachable trigger or exact-ELF inner-unwind witness was established. |
| Source-level inner panic reachability screen | PASS, scoped | Fixed parameter and bounds checks above; transitive machine-code proof incomplete. |
| Separate deployed-service capture controls | N/A | The user defined the CI reference host as the release scope. |

## Finding and acceptance

**E1B-ADV-KEYGEN · Medium evidence gap · provider and QA owners.** Observed: the current fixture fails at entropy collection, and callback panic occurs after expansion. Impact: the broader claim of verified erasure during a caught panic inside unmodified ML-DSA/SLH key expansion lacks direct evidence. Requirement: secret owners must wipe on error and unwind; claims must match the exact release ELF and tested path. The corrective choices are (1) obtain an exact-ELF inner-unwind witness with an explicitly defined fault model, or (2) complete a transitive source and machine-code reachability/cleanup proof and obtain independent acceptance of a narrowly justified exclusion. A CI-only hook changes the tested ELF. A debugger-forced panic in the exact ELF can exercise a manufactured edge but alone does not establish normal reachability. Re-review status: independent read-only automated reviewer examined source and matching x86 symbols and retained BLOCKED; no human approval or exclusion was granted.

This assessment made no product or CI changes. Commands used: `git status --short`, `git rev-parse HEAD`, focused `rg` and `sed` reads of the provider and vendored Rust source, `nm` and `objdump` of the matching x86 provider ELF, and `shasum -a 256` of both provider ELFs. The prior CI run supplies formatting, locked Clippy, locked release tests, KATs and native witness results; they were not rerun for this unchanged snapshot. Standards trace: FIPS 204 and 205 define the key-generation algorithms; the selected NIST SP 800-53 Rev. 5 engineering crosswalk is SC-12, SC-13 and SA-11. No FIPS validation, formal control baseline or NASA approval is claimed.
