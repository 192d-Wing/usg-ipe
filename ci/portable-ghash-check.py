"""Force the actual packaged POLYVAL runtime fallback on synthetic vectors."""
from pathlib import Path

import gdb


def register(name):
    return gdb.selected_frame().read_register(name)


def address(name):
    return int(register(name))


def memory(at):
    return gdb.selected_inferior().read_memory(at - 256, 256).tobytes()


def main():
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set disable-randomization off")
    gdb.execute("start", to_string=True)
    arch = gdb.selected_frame().architecture().name()
    arm = arch.startswith("aarch64")
    assert arm or arch.startswith("i386:x86-64")
    mappings = gdb.execute("info proc mappings", to_string=True).splitlines()
    base, = (int(row[0], 16) for row in map(str.split, mappings)
             if row and row[-1].endswith("/libusg_ipe.so") and int(row[3], 16) == 0)
    cache, entry, end = (base + int(n, 16) for n in
                         Path("portable-ghash-offsets.txt").read_text().split())
    # cpufeatures uses 0 for unavailable and 255 for uninitialized. Force its
    # cached result in the test inferior so the shipped branch executes.
    gdb.selected_inferior().write_memory(cache, b"\x00")
    gdb.Breakpoint(f"*{entry:#x}", internal=True).silent = True
    gdb.Breakpoint(f"*{end:#x}", internal=True).silent = True
    work = (tuple(f"x{i}" for i in (3, 4, 5, 6, 7, 8, 9, 10, 11)) if arm
            else ("rax", "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11"))
    vectors = (tuple(f"v{i}" for i in range(32)) if arm
               else tuple(f"xmm{i}" for i in range(16)))
    sp_name = "sp" if arm else "rsp"
    exits = []
    pending = None
    verified = 0
    gdb.events.exited.connect(lambda event: exits.append(getattr(event, "exit_code", None)))
    while not exits:
        gdb.execute("continue", to_string=True)
        if exits:
            break
        pc = address("pc")
        sp = address(sp_name)
        if pc == entry:
            assert pending is None
            pending = sp, memory(sp), tuple(str(register(v)) for v in vectors)
        else:
            assert pc == end and pending is not None
            original_sp, original_bytes, original_vectors = pending
            assert sp == original_sp and memory(sp) == original_bytes
            assert all(address(reg) == 0 for reg in work)
            assert tuple(str(register(v)) for v in vectors) == original_vectors
            pending = None
            verified += 1
    assert exits == [0] and pending is None and verified > 0
    print(f"PASS runtime portable GHASH stack and register erasure on {verified} blocks", flush=True)


main()
