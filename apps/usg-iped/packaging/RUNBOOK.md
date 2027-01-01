# Linux staging and rollback

These are offline engineering bundles. A local one-use ML-DSA-87 witness binds the manifest to a separately retained public-key digest. It cannot authenticate a publisher. Require an approved builder, release signature, runtime pins and independent approval before distribution.

From a trusted workspace root with Cargo, Python 3.9+, LLVM tools and the target linker explicitly set in Cargo’s target linker variable, run the following for each of arm64, sse2 and avx512. Use a new private output directory each time. Keep the printed pin separately. Use the verifier from the trusted checkout. The SBOM covers the whole workspace resolution including test dependencies.

```sh
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
# For x86 set CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER to the approved compiler driver.
python3 apps/usg-iped/packaging/package.py build arm64 target/private-arm
python3 apps/usg-iped/packaging/package.py verify arm64 target/private-arm "$PIN"
```

On an isolated native Linux host verify the immutable directory again, then run the same verify command with an additional runtime JSON path. Supply an independently approved map of canonical absolute loader and library paths to lowercase SHA-256 hashes. Use an empty JSON object for static ARM64. Require a trusted system image with no loader overrides or preload. The runtime check uses the system loader to list dependencies before running the linked vectors. SSE2 forces the ChaCha20 backend. AVX-512 requires OS-enabled AVX and AVX512F with normal dispatch. CPU presence and vectors alone cannot prove register erasure or that every algorithm used that ISA. Repeat native erasure and interoperability gates separately.

Stage the verified executable as root-owned mode 0755 in an immutable version directory. Retain the matching debug file offline. Keep the previous verified directory and configuration. Replace all example identities, endpoint addresses, selectors and credential labels in a separate protected configuration. Follow the packaged README startup contract for supervisor permissions, credential mount, swap and retention policy, descriptor order and TUN preparation. The supervisor controls swap, privileged debugging and crash collection. The service does not lock its address space. Use a dedicated non-root service account with no capabilities. Run check and the target assure command under that account before handing over descriptors.

Install fail-closed firewall drops for protected traffic on every cleartext egress and ingress before adding tunnel routes. Keep explicit outer peer routes and allow only configured outer protocols and endpoints. Keep drops through restart, shutdown and rollback. Require authenticated Child SAs and bidirectional protected probes per configured tunnel before admitting workloads. Process startup alone is insufficient. On failure isolate traffic, terminate via SIGTERM, wait for exit and descriptor closure, and have the supervisor remove stale routes and devices. Reverify the previous executable, runtime and compatible configuration before restarting with fresh descriptors and new handshakes. Never restore sequence counters or old SA material.

To repeat the negative packaging checks against a verified ARM64 bundle, run `python3 -B apps/usg-iped/packaging/check_bundle.py target/private-arm "$PIN"`. This uses disposable copies and simulates only the platform identification for a static runtime mismatch. It never executes the target program.
