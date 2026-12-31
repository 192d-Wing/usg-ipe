# E3 provenance for the exact release assurance artifacts

**Decision.** E3 PASS for the exact distribution bundle. Release publication remains a separate decision.

**Scope.** ARM64 and x86-64 Linux CI reference packages from source `6a82a785be6c0929c16f9045e1e7d2bc70e21802`, tree `72bf91387614f2b204ace4d1add2d5a96fc0363a`. The [assurance run](https://github.com/1456055067/usg-ipe/actions/runs/52926709798), attempt 1, passed both native targets, forced SSE2, hosted AVX-512, and the aggregate check. The ARM64 and x86-64 archives below are the original outputs. SSE2 and AVX-512 were verification jobs and their distinct evidence outputs are outside the distribution bundle.

| Native archive | Original artifact ID | SHA-256 |
| --- | --- | --- |
| ARM64 | `18313612602` | `8931868ab0d6faeef1117427c3f859fbf57a34cdb7a884405a71f01a31d65c33` |
| x86-64 | `18314580703` | `53acf1760641a5e43c473733601d5c835aca22ffe8b1b433ea06edf5b70c1dc7` |

The [binding workflow](https://github.com/1456055067/usg-ipe/blob/d040b9d623300e411723546c102591cfa87c1427/.github/workflows/e3-bind-assurance.yml) ran at signing commit `d040b9d623300e411723546c102591cfa87c1427` on `ci/e3-bind-6a82a78`. It checked the pinned source SHA, branch, workflow path, successful run and attempt, each of the five job results, and the original archive IDs and API digests. It imported the original bytes without rebuilding. The signing commit adds only the binding workflow and its verifier to the assurance candidate.

The signed manifest binds both archive digests and separately records the provider and reference host ELFs, matching debug files, Rust runtime, and production build records. The x86 archive provides the shared lockfile and SBOM. The manifest binds the exact source tree, Cargo manifests, assurance workflow, packaging script and SBOM generator. Both build records identify the native target, production profile, Rust 1.100.0, `-Dwarnings` and lockfile SHA-256 `7adfce1cd57bc1789bb8c8d157aca964dfc7d2934e919070139ff39a4405a736`. Provider SHA-256 is `02d4b6561d4ce07456087a314791c7b84f20fa3b3c49fd31b984394fb2dc67de` on ARM64 and `b8e525d5d7b2180dad03b00069b94318512f5e43dc82e9c365aac57204021cc9` on x86-64.

## Verification and gate decisions

| Gate | Result |
| --- | --- |
| Source, CI and native package identity | PASS. Independently downloadable original archives match their pinned API digests. Both signed bundle archives match their originals byte for byte. Native package records match the target and source. |
| Exact package checksums | PASS. ARM64 37/37 and x86-64 4/4 outer plus 37/37 native checksums verified. |
| Build and test gates | PASS. Native assurance jobs passed. Local `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings` and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` passed with 88 tests and one separately guarded stack fixture ignored. YAML parse, Python compile and `git diff --check` passed. |
| Signed evidence | PASS. [Signing run 52929157988](https://github.com/1456055067/usg-ipe/actions/runs/52929157988) and the local verifier validated the GitHub OIDC signature and pinned identity claims. The verifier rejected a wrong workflow SHA, altered archive and altered manifest. |
| Independent re-review | PASS. Read-only automated reviewer `e3_exact_review` independently downloaded the bundle, compared the original archive bytes, verified the internal checksums and five Git input hashes, and reproduced the signature check with Ruby OpenSSL and live GitHub JWKS. The reviewer verified the audience, exact signer SHA, workflow and run claims. |

**E3-PRIVATE-ATTESTATION.** Release engineering owns the source-to-artifact binding for this private repository. The previous approval applied to different distribution bytes. The substitute uses a signed GitHub OIDC workload identity token whose audience commits to the manifest digest. This is a post-build binding of the original CI bytes. It does not claim a native GitHub build attestation, timestamp authority or transparency log entry. Verifiers must obtain the reviewed signing workflow SHA independently and have access to the issuer's signing key. Key rotation can limit later verification. The original images and tools remain represented by their recorded build inputs and CI evidence.

The [signed bundle](https://github.com/1456055067/usg-ipe/actions/runs/52929157988/artifacts/18315017033) contains both original ZIPs, `manifest.json` and `provenance.jwt`. Its manifest SHA-256 is `a8cebc90cbce6d5b49466cfc6db0c52bec1c9fc44c4e1a0cbb0264dfcf44709b`. GitHub lists expiration on 2027-03-31 UTC. A local copy is at `/private/tmp/ipe-e3-6a82-signed`. From the reviewed signing checkout, run `python3 ci/e3-bind-assurance.py verify /private/tmp/ipe-e3-6a82-signed d040b9d623300e411723546c102591cfa87c1427`.

Selected NIST SP 800-53 Rev. 5 evidence maps to CM-2 for the source baseline, RA-5 for the CI advisory check, SA-11 for verification and SR-4 for provenance. The Power of Ten screen records warnings-denied checks and explicit failure conditions. Release publication remains a separate decision.
