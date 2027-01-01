"""Check cleanup control flow in retained production daemon disassemblies.

This is structural evidence. It does not execute an unwind or sample registers.
"""
import argparse
from pathlib import Path
import re
import subprocess


def instructions(path):
    lines = path.read_text().splitlines()
    return [(int(match.group(1), 16), match.group(2)) for line in lines
            if (match := re.match(r"\s*([0-9a-f]+):\s+(?:[0-9a-f]{2}(?:\s+|$)|[0-9a-f]{8}\s+)+(.+)", line))]


def check(profile, path):
    code = instructions(path)
    assert code, f"{profile}: empty disassembly"
    entries = [(pc, op) for pc, op in code if "_Unwind_Resume" in op]
    assert len(entries) == (2 if profile == "arm64" else 1), f"{profile}: unwind branches"
    if profile == "arm64":
        clear = "aes::exit_registers::native::clear"
    else:
        # The x86 linker calls the external clear leaf through one GOT entry.
        prior = [op for address, op in code if entries[0][0] - 20 <= address < entries[0][0]]
        match = next((re.search(r"# (0x[0-9a-f]+)", op) for op in prior
                      if "callq" in op and "# 0x" in op), None)
        assert match, f"{profile}: no clear call before resume"
        clear = match.group(1)
    clears = [(pc, op) for pc, op in code if clear in op and ("bl" in op or "callq" in op)]
    assert len(clears) >= len(entries) + 1, f"{profile}: cleanup calls"
    for pc, _ in entries:
        before = [op for address, op in code if pc - 256 <= address < pc]
        assert any(clear in op and ("bl" in op or "callq" in op) for op in before), (
            f"{profile}: unwind lacks nearby register cleanup")
        assert any("Secret" in op and "drop" in op for op in before), (
            f"{profile}: unwind lacks nearby Secret drop")
    assert any("Secret>::wipe_checked" in op for _, op in code), f"{profile}: normal wipe"
    assert any("Secret" in op and "drop" in op for _, op in code), f"{profile}: fault drop"
    print(f"{profile}: PASS structural cleanup call sites; runtime unwind unobserved")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?")
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--profile", choices=("arm64", "sse2", "avx512"))
    args = parser.parse_args()
    if args.elf:
        assert args.profile and not args.directory
        symbols = subprocess.check_output(["llvm-nm", "-S", "-n", "-C", str(args.elf)], text=True)
        match = re.search(r"^([0-9a-f]+) ([0-9a-f]+) [tT] <usg_ipe::schedule::Schedule>::expand", symbols, re.MULTILINE)
        assert match, "Schedule::expand symbol missing"
        start, size = (int(value, 16) for value in match.groups())
        listing = subprocess.check_output(["llvm-objdump", "--disassemble", "--demangle",
                                           f"--start-address={start:#x}",
                                           f"--stop-address={start + size:#x}", str(args.elf)], text=True)
        import tempfile
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "expand.txt"
            path.write_text(listing)
            check(args.profile, path)
    else:
        assert args.directory
        for target in ("arm64", "sse2", "avx512"):
            check(target, args.directory / f"{target}-expand.txt")
