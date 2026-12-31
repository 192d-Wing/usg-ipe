#!/usr/bin/env python3
"""Verify a reviewed main-branch CI release bundle before any tag is created.

This is a release-process check. It does not create tags or approve a release.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile


REPO = "192d-Wing/usg-ipe"
WORKFLOW = ".github/workflows/assurance.yml"
JOBS = {
    "verify",
    "verify-arm64",
    "verify-sse2",
    "verify-avx512",
    "release-assurance-matrix",
    "attest",
    "release-provenance",
}
INPUTS = {WORKFLOW, "Cargo.lock", "ci/package-linux-x86_64.sh"}
ARTIFACTS = {"assurance": "assurance.zip", "e1b-arm64": "e1b-arm64.zip"}
FILE_HASHES = INPUTS | {
    "evidence/x86-64/e1b/libusg_ipe.so",
    "evidence/x86-64/e1b/libusg_ipe.so.debug",
    "evidence/arm64/libusg_ipe.so",
    "evidence/arm64/libusg_ipe.so.debug",
    "evidence/assurance.zip",
    "evidence/e1b-arm64.zip",
}
HEX40 = re.compile(r"[0-9a-f]{40}\Z")


def fail(message):
    raise ValueError(message)


def command(*argv):
    return subprocess.check_output(argv)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def api(path):
    return json.loads(command("gh", "api", "--hostname", "github.com", f"repos/{REPO}/{path}"))


def parse_manifest(raw, sha, run, attempt):
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeDecodeError:
        fail("manifest is not ASCII")
    expected_header = [
        f"source {sha}",
        f"run {run} attempt {attempt}",
        f"workflow {REPO}/{WORKFLOW}@refs/heads/main",
    ]
    if lines[:3] != expected_header:
        fail("manifest source, run, attempt, or workflow mismatch")
    files = {}
    artifacts = {}
    for line in lines[3:]:
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if match:
            value, name = match.groups()
            if name in files:
                fail(f"duplicate manifest file: {name}")
            files[name] = value
            continue
        match = re.fullmatch(r"artifact (assurance|e1b-arm64) id=([0-9]+) digest=sha256:([0-9a-f]{64})", line)
        if match:
            name, artifact_id, value = match.groups()
            if name in artifacts:
                fail(f"duplicate manifest artifact: {name}")
            artifacts[name] = (int(artifact_id), value)
            continue
        fail(f"unrecognized manifest line: {line!r}")
    if set(files) != FILE_HASHES or set(artifacts) != set(ARTIFACTS):
        fail("manifest fields missing or unexpected")
    return files, artifacts


def check_zip(path, checksums_name, prefix):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) > 1000 or sum(member.file_size for member in archive.infolist()) > 256 * 1024 * 1024:
            fail(f"oversized ZIP contents in {path.name}")
        if len(names) != len(set(names)):
            fail(f"duplicate ZIP members in {path.name}")
        if any(name.startswith("/") or ".." in Path(name).parts for name in names):
            fail(f"unsafe ZIP member in {path.name}")
        checksums = archive.read(checksums_name).decode("ascii").splitlines()
        checked = set()
        for line in checksums:
            match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            if not match:
                fail(f"malformed checksum line in {path.name}")
            expected, relative = match.groups()
            if relative in checked or relative.startswith("/") or ".." in Path(relative).parts:
                fail(f"duplicate or unsafe checksum member in {path.name}")
            checked.add(relative)
            if digest(archive.read(prefix + relative)) != expected:
                fail(f"internal checksum mismatch: {path.name}:{relative}")
        for name in ("libusg_ipe.so", "libusg_ipe.so.debug"):
            if name not in checked:
                fail(f"missing provider checksum: {path.name}:{name}")
        return {name: digest(archive.read(prefix + name)) for name in ("libusg_ipe.so", "libusg_ipe.so.debug")}


def verify_attestation(path, sha):
    result = json.loads(command(
        "gh", "attestation", "verify", str(path), "--repo", REPO,
        "--signer-workflow", f"{REPO}/{WORKFLOW}",
        "--signer-digest", sha,
        "--source-digest", sha, "--source-ref", "refs/heads/main",
        "--hostname", "github.com",
        "--format", "json",
    ))
    actual = digest(path.read_bytes())
    for entry in result:
        subjects = entry["verificationResult"]["statement"]["subject"]
        if any(subject["name"] == path.name and subject["digest"].get("sha256") == actual for subject in subjects):
            return
    fail(f"signed subject mismatch: {path.name}")


def verify(sha, run, bundle_dir):
    if not HEX40.fullmatch(sha) or not run.isdecimal():
        fail("expected a full source SHA and numeric run ID")
    run_data = api(f"actions/runs/{run}")
    if any((
        run_data["head_sha"] != sha,
        run_data["head_branch"] != "main",
        run_data["event"] != "push",
        run_data["status"] != "completed",
        run_data["conclusion"] != "success",
        run_data["path"] != WORKFLOW,
    )):
        fail("run source, branch, event, workflow, or conclusion mismatch")
    if api(f"compare/{sha}...main")["status"] not in {"identical", "ahead"}:
        fail("candidate is no longer on main")
    attempt = run_data["run_attempt"]
    job_data = api(f"actions/runs/{run}/attempts/{attempt}/jobs?per_page=100")
    if job_data["total_count"] > 100:
        fail("job list requires pagination")
    jobs = {}
    for job in job_data["jobs"]:
        name = job["name"]
        if name in jobs:
            fail(f"duplicate job name: {name}")
        jobs[name] = job["conclusion"]
    if not JOBS.issubset(jobs) or any(jobs[name] != "success" for name in JOBS):
        fail("a required native or provenance job is missing, skipped, or failed")

    bundle = Path(bundle_dir)
    manifest = bundle / "release-manifest.txt"
    files, manifest_artifacts = parse_manifest(manifest.read_bytes(), sha, run, attempt)
    artifact_data = api(f"actions/runs/{run}/artifacts?per_page=100")
    if artifact_data["total_count"] > 100:
        fail("artifact list requires pagination")
    api_artifacts = artifact_data["artifacts"]
    for name, filename in ARTIFACTS.items():
        matches = [item for item in api_artifacts if item["name"] == name]
        if len(matches) != 1 or matches[0]["expired"]:
            fail(f"missing, duplicate, or expired original artifact: {name}")
        item = matches[0]
        path = bundle / filename
        actual = digest(path.read_bytes())
        if (item["id"], item["digest"]) != (manifest_artifacts[name][0], f"sha256:{actual}"):
            fail(f"artifact API digest or ID mismatch: {name}")
        if files[f"evidence/{filename}"] != actual or manifest_artifacts[name][1] != actual:
            fail(f"manifest archive digest mismatch: {name}")

    for name in INPUTS:
        if digest(command("git", "show", f"{sha}:{name}")) != files[name]:
            fail(f"source input digest mismatch: {name}")
    for name in (*ARTIFACTS.values(), manifest.name):
        verify_attestation(bundle / name, sha)
    packages = (
        ("assurance.zip", "e1b/SHA256SUMS", "e1b/", "evidence/x86-64/e1b"),
        ("e1b-arm64.zip", "SHA256SUMS", "", "evidence/arm64"),
    )
    for filename, checksums, prefix, manifest_prefix in packages:
        provider_hashes = check_zip(bundle / filename, checksums, prefix)
        for name, value in provider_hashes.items():
            if files[f"{manifest_prefix}/{name}"] != value:
                fail(f"manifest provider digest mismatch: {filename}:{name}")
    print(f"PASS: exact main-branch run {run}, source {sha}, both archives and three signed subjects")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--bundle-dir", required=True)
    args = parser.parse_args()
    try:
        verify(args.sha, args.run, args.bundle_dir)
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
