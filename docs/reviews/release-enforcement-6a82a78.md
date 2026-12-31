# Release tag enforcement

**Decision.** PASS for repository release tag enforcement on the reviewed snapshot. Release publication remains a separate decision.

The private GitHub repository uses [active tag ruleset 30960896](https://github.com/1456055067/usg-ipe/rules/30960896) for all tags. The rule requires `verify-x86-64-release`, `verify-arm64`, `verify-sse2`, `verify-avx512`, and `release-assurance-matrix` from the GitHub Actions app (integration 15368). The rule applies on tag creation, blocks updates and deletion, and has no bypass actors. There were no pre-existing tags at verification time.

The [assurance workflow at 6a82a78](https://github.com/1456055067/usg-ipe/blob/6a82a785be6c0929c16f9045e1e7d2bc70e21802/.github/workflows/assurance.yml) gives the plain x86-64 job a unique check name. Its matrix job runs after all four jobs and explicitly exits with failure unless every result is success in that run. A software AES diagnostic build cannot qualify. The AVX-512 job now pins GitHub-hosted Ubuntu 24.04, validates the x86-64 ELF package and executes the provider with its mandatory AVX-512 CPU and OS check. A hosted runner without usable AVX-512 fails the job.

## Verification

| Check | Evidence |
| --- | --- |
| Tag enforcement | GitHub rejected the test tag on `b97ecd31208c3b3b8f829b44c963cae82bea8771`. Rule suite `6209255088` records a required status check failure for the final policy. Tag lookup returned 404. |
| Matrix logic | YAML parse and Bash syntax checks passed. The implementation pass exercised 512 combinations. The separate automated reviewer exercised 768 combinations including an unset software override. Only all-success runs with the ordinary AES configuration qualified. |
| Local build | The clean isolated checkout passed `cargo fmt --all --check`, `cargo clippy --locked --offline --all-targets -- -D warnings`, and `RUSTFLAGS=-Dwarnings cargo test --locked --offline --release` with Rust 1.100.0. 88 tests passed and the separately guarded stack fixture was ignored. |
| Native CI | [Run 52926709798](https://github.com/1456055067/usg-ipe/actions/runs/52926709798) passed all four required native checks and the matrix check on exact commit `6a82a785be6c0929c16f9045e1e7d2bc70e21802`, as bound in the independently verified [E3 manifest](e3-release-provenance-6a82a78.md). The matrix log recorded four explicit successes. |
| Independent review | Read-only automated reviewer `release_enforcement_review` verified the server rule, app binding, Bash gate, hosted AVX-512 predicate and skipped-job handling. Scoped PASS for policy and workflow. |

The first draft's compound Bash test could fall through to the final override check after a matrix failure. The final workflow uses explicit exits and a new matrix check name. The old workflow run cannot supply that required context. The changes relative to the prior assurance baseline `14dd475` are limited to the assurance workflow. The default branch was not moved.

**E1B-ADV-RECURRENCE.** The earlier evidence showed ordinary CI ran the matrix without repository enforcement. The release governance owner now has an active tag rule and a recorded denied attempt. The required-check names assume trusted authors of GitHub Actions workflows. The application source restriction identifies the GitHub Actions app and does not pin a workflow file. Existing scope and provenance gates still apply to the exact artifacts to be released. The review covers repository tags, not distribution outside GitHub. No tag or release was published.

Selected NIST SP 800-53 Rev. 5 evidence mapping covers CM-2 for release configuration, SA-11 for verification and SR-4 for binding evidence to a revision. The gate reports finite, explicit result states and treats missing success as a failure.
