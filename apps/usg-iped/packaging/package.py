"""Build or verify a private staged directory from a trusted workspace root."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import zlib

APP = Path("apps/usg-iped")
PAYLOAD = {"usg-iped", "usg-iped.debug", "example.toml", "README.md",
           "RUNBOOK.md", "sbom.json"}
LOCK = ["--locked", "--offline"]
ARM = "aarch64-unknown-linux-musl"
X86 = "x86_64-unknown-linux-gnu"


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def run(*args, **kwargs):
    return subprocess.check_output(args, **kwargs).decode().strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources():
    files = [Path(name) for name in ("Cargo.toml", "Cargo.lock", "examples/sbom.rs")]
    for root in ("src", "apps/usg-iped", "vendor"):
        files.extend(p for p in Path(root).rglob("*") if p.is_file()
                     and "__pycache__" not in p.parts)
    return hashlib.sha256(json.dumps({str(p): digest(p) for p in sorted(files)},
                                     sort_keys=True).encode()).hexdigest()


def witness(action, directory):
    run("cargo", "run", "-q", *LOCK, "--release", "-p", "usg-iped",
        "--example", "attest", "--", action, directory)


def inspect(elf, debug, mode):
    for path in (elf, debug):
        with path.open("rb") as stream:
            header = stream.read(20)
        require(header[:6] == b"\x7fELF\x02\x01" and
                int.from_bytes(header[18:20], "little") == (183 if mode == "arm64" else 62),
                "wrong ELF architecture")
    notes = run("llvm-readelf", "-lnWd", elf)
    ids = re.findall(r"Build ID: ([0-9a-f]+)", notes)
    require(len(ids) == 1 and len(ids[0]) == 32, "missing ELF identity")
    require([ids[0]] == re.findall(r"Build ID: ([0-9a-f]+)",
                                  run("llvm-readelf", "-n", debug)), "symbol ID")
    require(".debug_info" in run("llvm-readelf", "-SW", debug), "missing symbols")
    libs = sorted(re.findall(r"NEEDED.*?\[(.*?)\]", notes))
    loaders = re.findall(r"Requesting program interpreter: (.*?)\]", notes)
    if mode == "arm64":
        require(not loaders and not libs, "expected static ELF")
    else:
        require(loaders == ["/lib64/ld-linux-x86-64.so.2"] and
                set(libs) <= {"libc.so.6", "libpthread.so.0", "libdl.so.2",
                              "libgcc_s.so.1", "ld-linux-x86-64.so.2"}
                and "libc.so.6" in libs, "unexpected runtime")
    if mode == "sse2":
        require("chacha20::backends::avx2::" not in run("llvm-nm", "-C", elf),
                "unexpected ChaCha20 backend")
    return dict(build_id=ids[0], needed=libs, interpreter=loaders)


def check_debug_link(elf, debug):
    with tempfile.TemporaryDirectory() as tmp:
        section = Path(tmp) / "link"
        run("llvm-objcopy", "--dump-section", ".gnu_debuglink=" + str(section),
            elf, Path(tmp) / "copy")
        name = debug.name.encode() + b"\0"
        crc = zlib.crc32(debug.read_bytes()).to_bytes(4, "little")
        require(section.read_bytes() == name + bytes(-len(name) % 4) + crc,
                "wrong debug link")


def build(mode, out):
    out.mkdir(mode=0o700)
    before = sources()
    target = ARM if mode == "arm64" else X86
    linker = os.environ["CARGO_TARGET_" + target.upper().replace("-", "_") + "_LINKER"]
    if linker == "rust-lld":
        linker = Path(run("rustc", "--print", "target-libdir")).parent / "bin/rust-lld"
    else:
        linker = Path(shutil.which(linker))
    flags = '--cfg chacha20_backend="sse2"' if mode == "sse2" else ""
    env = dict(os.environ, RUSTFLAGS=flags)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    link = ("-Wl," if target == X86 else "") + "--build-id=uuid"
    cmd = ["cargo", "rustc", *LOCK, "--profile", "production", "-p", "usg-iped",
           "--bin", "usg-iped", "--target", target, "--", "-C", "link-arg=" + link]
    meta = run("cargo", "metadata", *LOCK, "--format-version", "1")
    root = Path(json.loads(meta)["target_directory"])
    run(*cmd, env=env)
    full = root / target / "production/usg-iped"
    elf, debug = out / "usg-iped", out / "usg-iped.debug"
    run("llvm-objcopy", "--only-keep-debug", full, debug)
    run("llvm-objcopy", "--strip-debug", "--add-gnu-debuglink=" + str(debug), full, elf)
    info = inspect(elf, debug, mode)
    require(inspect(full, debug, mode) == info, "link identity changed")
    with tempfile.TemporaryDirectory() as tmp:
        section = Path(tmp) / "section"
        def code(path):
            run("llvm-objcopy", "--dump-section", ".text=" + str(section),
                path, Path(tmp) / "copy")
            return digest(section)
        require(code(full) == code(elf), "executable code changed")
    for name in ("config/example.toml", "README.md", "packaging/RUNBOOK.md"):
        shutil.copyfile(APP / name, out / Path(name).name)
    (out / "sbom.json").write_text(run("cargo", "run", *LOCK, "-q", "--release",
                                      "--example", "sbom", input=meta.encode()) + "\n")
    require(before == sources(), "workspace changed")
    record = dict(scope="local-only", profile=mode, target=target, elf=info,
                  head=run("git", "rev-parse", "HEAD"), sources=before,
                  lock=digest(Path("Cargo.lock")), command=cmd, rustflags=flags,
                  compiler=run("rustc", "-Vv"), cargo=run("cargo", "-V"),
                  linker_sha256=digest(linker), linker_version=run(linker, *(["-flavor", "gnu"] if linker.name == "rust-lld" else []), "--version"),
                  objcopy=run("llvm-objcopy", "--version"), original=digest(full),
                  files={name: digest(out / name) for name in PAYLOAD})
    (out / "manifest.json").write_text(json.dumps(record, indent=2, sort_keys=True)+"\n")
    witness("sign", out)
    return digest(out / "public")


def verify(mode, out, pin):
    require(not out.is_symlink() and out.is_dir(), "invalid directory")
    require(set(p.name for p in out.iterdir()) ==
            PAYLOAD | {"manifest.json", "public", "signature"}, "unexpected contents")
    require(all(p.is_file() and not p.is_symlink() for p in out.iterdir()), "file type")
    require(pin == digest(out / "public"), "wrong witness")
    witness("verify", out)
    record = json.loads((out / "manifest.json").read_text())
    require(record["profile"] == mode and record["scope"] == "local-only", "profile")
    require(record["target"] == (ARM if mode == "arm64" else X86), "target")
    require(record["head"] == run("git", "rev-parse", "HEAD") and
            record["lock"] == digest(Path("Cargo.lock")) and
            record["sources"] == sources(), "wrong checkout")
    require(record["files"] == {n: digest(out / n) for n in PAYLOAD}, "payload digest")
    require(record["elf"] == inspect(out / "usg-iped", out / "usg-iped.debug", mode),
            "ELF mismatch")
    check_debug_link(out / "usg-iped", out / "usg-iped.debug")


def native(mode, out, pins):
    machine = "aarch64" if mode == "arm64" else "x86_64"
    require(platform.system() == "Linux" and platform.machine() == machine, "wrong host")
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    exe = (out / "usg-iped").resolve()
    runtime = {}
    if mode != "arm64":
        loader = "/lib64/ld-linux-x86-64.so.2"
        paths = {Path(loader).resolve()}
        for line in run(loader, "--list", exe, env=env).splitlines():
            if line.strip().startswith("linux-vdso.so.1 "):
                continue
            path = line.split("=>")[-1].strip().split(" (")[0]
            require(path.startswith("/"), "unresolved runtime")
            paths.add(Path(path).resolve(strict=True))
        require(len(paths) >= 2, "missing libc")
        runtime = {str(p): digest(p) for p in paths}
    require(runtime == json.loads(pins.read_text()), "runtime pin mismatch")
    print(run(exe, "assure", mode, env=env))
    print(run(exe, "check", "--config", out / "example.toml", env=env))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "verify"])
    parser.add_argument("mode", choices=["arm64", "sse2", "avx512"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("pin", nargs="?")
    parser.add_argument("runtime", type=Path, nargs="?")
    args = parser.parse_args()
    require((args.action == "build") == (args.pin is None), "verify requires a pin")
    key = args.pin if args.action == "verify" else build(args.mode, args.directory)
    verify(args.mode, args.directory, key)
    if args.runtime:
        native(args.mode, args.directory, args.runtime)
    print(args.mode, "verified local witness", key)
