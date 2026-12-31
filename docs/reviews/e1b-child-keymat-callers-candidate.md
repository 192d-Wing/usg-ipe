# E1b borrowed and owned Child SA KEYMAT audit

**Release HOLD.** Baseline `1dc86d78e313979afebc394bf4b4f709d9198a7c`; candidate `34322f4da33fbcd7d67d4436ce65cc241a840c03`, tree `1537d6fdcf7e770b56e721f7f96a48d5a3793c8d`. Scope is the native Linux CI reference host and built-in production provider. Rust 1.100.0 builds the ARM64 and x86-64 packages. The x86-64 package also runs on qualified AVX-512 hardware. Codex authored the workflow edit. Independent read-only reviewer `prf_review` examines the linked artifacts.

## Ownership and test boundaries

`Peer::handle_with` lends KEYMAT during the synchronous callback. `Plane::stage` borrows the two directional slices and loads original SAD fields. `Peer::handle` can produce `Action::InstallChildSa` with an owning `ChildKeymat`. `Plane::apply` and direct `Plane::install` borrow that heap-backed owner for the same insertion path, then its drop wipes the allocation. The insertion rollback guard protects the original SAD slot during loading. Deletion removes the SPI lookup and clears both traffic keys in the original slot.

The native borrowed fixtures exercise stage rejection, activation rollback, both rekeys and unwind around staging and deletion. The owned fixture watches KEYMAT at free on queued delivery, direct installation, rejection and caught unwind. Existing SAD witnesses check the original installed slots, and lifecycle tests check both directions and rejection of retired ESP. The allocation gate covers caller-buffer paths and the borrowed lifecycle, since owned installation uses a deliberate heap owner. [Borrowed handoff](e1b-host-keymat-handoff.md) · [Owned handoff](e1b-owned-child-keymat.md) · [Teardown](e1b-child-delete-unwind.md)

## Baseline linked review

The reviewer traced `Schedule::child_into` writing the original action owner at ARM64 `0x52fb4` and x86-64 `0x85ef5`. The owned constructors transfer 72 bytes directly to the zero-initialized heap through the scrubbed copy helper. Action moves carry the heap pointer and metadata. Constructor unwind reaches the actual owner destructor. Delivery unwind clears the original action scratch, including the representative borrowed callback landings at ARM64 `0x45e9c` and x86-64 `0x7430a` in the linked host.

The concrete host `Plane::apply` calls insertion and consumes the Child owner. The two directional loads write final initialized SAD fields at ARM64 `0x543c0`/`0x543d0` and x86-64 `0x86b3d`/`0x86b5b`. Insertion unwind resets that original slot at `0x54448` and `0x86bbd`. Delete clears both original TrafficKey fields at `0x53f08`/`0x53f10` and `0x86550`/`0x8655d`. No surviving keyed spill was confirmed in these baseline paths.

The owned fixture inspects the original 72-byte allocation immediately before forwarding the free call, with synthetic material and no key output. The direct install path invokes the common insert routine and drops the owned Child at ARM64 `0x5ed14`/`0x5edf0` and x86-64 `0x923f0`/`0x924d6`. Rekey failure checks that the active ESP SPI is still the old one. Successful Child rekey changes it. The subsequent IKE rekey checks that the peers agree on the new IKE SPIs and still exchange ESP before teardown.

| Gate | Result |
| --- | --- |
| Local formatting, Clippy and release suites | PASS. `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release`. Tests cover owned lifecycle, borrowed rollback, delete unwind and allocation-free negotiation, rekeys and established packet processing. |
| Native borrowed and owned paths | PASS on ARM64 job `163765272592`, x86-64 job `163765272958` and qualified EPYC 9V74 AVX-512 job `163768365105`. Owned KEYMAT at-free checks, both rekeys, rollback, callback unwind, four original SAD key slots and rejection of retired ESP all passed. [Run 52897862913](https://github.com/1456055067/usg-ipe/actions/runs/52897862913) |
| Matching-symbol identity | The reviewer verified all 35 manifest entries per package and checked all file-backed allocated section bytes and virtual addresses. The provider and reference host match the baseline apart from their GNU build-ID notes. |
| Independent E1b review | Scoped PASS from `prf_review` for the packaged borrowed and owned paths. No remaining secret spill was confirmed. Provider-wide E1b remains open. |

The ARM64 provider build ID and debug-link CRC are `af0b0e46dbc00828bfdec651ccb66ea9` / `13a8426e`, and the linked host pair is `e8b298a7679effd2573282ec5ace1a8c` / `5e8b12ff`. The x86-64 pairs are `d889d4794884236b9b2516d926f90bd4` / `50232969` and `012eae02b061bc951502b7008c92429c` / `743496fb`. Manual dispatch skipped push-only attestation.

Runtime faults are injected at callback and ownership boundaries. The cleanup between the directional SAD loads is verified through linked synchronous unwind landings. The at-free witness observes the owned source allocation, and the separate teardown witness reads the original retired SAD slots. This scope uses the packaged reference host and provider.

RFC 7296 defines KEYMAT and Child SA lifecycle and RFC 4303 defines ESP SA use. The original E1 destruction requirement applies to both APIs and the installed SAD. The engineering crosswalk maps SC-12 to key retirement, SA-11 to testing and independent assessment, and SR-4 to binary identity. Power of Ten screening covers bounded allocation, checked admission, narrow borrowed lifetimes, explicit state retirement and warnings-denied builds. [Initial review](secure-engineering-v3.md)
