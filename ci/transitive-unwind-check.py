"""Track synthetic provider owners across the exact Linux unwind runtime."""
import hashlib
import pathlib

import gdb


def word(register, frame=None):
    frame = frame or gdb.selected_frame()
    return int(frame.read_register(register)) & ((1 << 64) - 1)


def memory(address, size):
    return gdb.selected_inferior().read_memory(address, size).tobytes()


def fingerprints(address, size, omit=frozenset()):
    assert 12 <= size <= 4096
    value = memory(address, size)
    found = {value[i:i + 8]: i for i in range(0, size - 7, 4)
             if i not in omit and len(set(value[i:i + 8])) >= 5}
    assert found, "checkpoint owner has no recognizable working state"
    return found


def mapped_base(name):
    rows = (line.split()
            for line in gdb.execute("info proc mappings", to_string=True).splitlines()
            if pathlib.Path(line.split()[-1] if line.split() else "").name == name)
    base, = (int(row[0], 16) for row in rows if int(row[3], 16) == 0)
    return base


def stack_candidates(stack, sample, exclude=0):
    # PR_SET_DUMPABLE=0 denies /proc/PID/maps after host startup. Probe only
    # readable stack pages, and record the probed span with every result.
    for span in (64, 32, 16, 8, 4, 2, 1):
        size = span * 1024
        try:
            data = memory(stack - size, size)
            break
        except gdb.MemoryError:
            continue
    else:
        raise AssertionError("no readable stack window below checkpoint")
    start = stack - size
    result = []
    index = data.find(sample)
    while index >= 0:
        address = start + index
        if not exclude <= address < exclude + 32:
            result.append(address - stack)
        index = data.find(sample, index + 1)
    return size, result[:8]


def verify_runtime():
    expected = dict(line.split() for line in pathlib.Path("unwind-runtime.txt").read_text().splitlines())
    assert len(expected) == 4 and "libgcc_s.so.1" in expected and "libc.so.6" in expected
    loaded = {pathlib.Path(obj.filename).name: obj for obj in gdb.objfiles() if obj.filename}
    for name, identity in sorted(expected.items()):
        obj = loaded[name]
        if identity.startswith("sha256:"):
            assert name.startswith("libstd-")
            got = "sha256:" + hashlib.sha256(pathlib.Path(obj.filename).read_bytes()).hexdigest()
        else:
            got = obj.build_id
        assert got == identity, f"unexpected mapped runtime identity: {name}"
        print(f"pinned unwind runtime {name} {identity}")

def saved_state(arm, frame):
    registers = (tuple(f"x{i}" for i in range(19, 29)) if arm
                 else ("rbx", "rbp", "r12", "r13", "r14", "r15"))
    for register in registers:
        yield word(register, frame).to_bytes(8, "little")
    if arm:
        for i in range(8, 16):
            value = frame.read_register(f"v{i}")["d"]["u"][0]
            yield int(value).to_bytes(8, "little")


def main():
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set disable-randomization off")
    gdb.execute("set print frame-arguments none")
    gdb.execute("start", to_string=True)
    verify_runtime()
    arch = gdb.selected_frame().architecture().name()
    arm = arch.startswith("aarch64")
    assert arm or arch.startswith("i386:x86-64")
    sp = "sp" if arm else "rsp"
    args = ("x0", "x1", "x2", "x3") if arm else ("rdi", "rsi", "rdx", "rcx")
    host = mapped_base("host-keymat-check")
    runtime = mapped_base("libgcc_s.so.1")
    raise_offset, resume_offset = map(
        lambda item: int(item, 16),
        pathlib.Path("unwind-runtime-offsets.txt").read_text().split(),
    )
    stops = {
        host + int(pathlib.Path("rekey-erasure-marker-offset.txt").read_text(), 16): "marker",
        host + int(pathlib.Path("rekey-unwind-owner-offset.txt").read_text(), 16): "owner",
        host + int(pathlib.Path("rekey-prf-input-marker-offset.txt").read_text(), 16): "input",
        runtime + raise_offset: "raise",
        runtime + resume_offset: "resume",
    }
    for address in stops:
        gdb.Breakpoint(f"*{address:#x}", internal=True).silent = True

    # Observe allocations from the host and the dynamically linked provider.
    allocators = {}
    gdb.execute("set language c")
    for name in ("malloc", "calloc", "realloc", "posix_memalign", "aligned_alloc", "memalign"):
        addr = int(gdb.parse_and_eval(f"(void *)&{name}"))
        if addr not in allocators:
            bp = gdb.Breakpoint(f"*{addr:#x}", internal=True)
            bp.enabled = False
            bp.silent = True
            allocators[addr] = bp
    allocation_scope = None
    measured = []
    completed = []
    exits = []
    phase = 0
    gdb.events.exited.connect(lambda event: exits.append(getattr(event, "exit_code", None)))
    while not exits:
        gdb.execute("continue", to_string=True)
        if exits:
            break
        pc = word("pc")
        if pc in allocators:
            assert allocation_scope is not None
            allocations += 1
            continue
        stop = stops[pc]
        stack = word(sp)
        if stop == "marker":
            event = word(args[0])
            if phase == 0 and event in (200, 201, 202, 203) and word(args[1]) in (35, 38, 41, 44):
                case = word(args[1])
                assert phase == 0 and case == completed[-1]
                if event in (200, 202):
                    assert allocation_scope is None
                    allocation_scope = event
                    allocations = 0
                    for bp in allocators.values():
                        bp.enabled = True
                else:
                    assert allocation_scope == event - 1
                    for bp in allocators.values():
                        bp.enabled = False
                    allocation_scope = None
                    if event == 201:
                        assert allocations > 0, "linked allocation control was invisible"
                    measured.append((case, event, allocations))
                    print(f"allocator case {case} marker {event} calls {allocations}", flush=True)
                    if event == 203:
                        assert allocations == 0, "inbound retry allocated"
                continue
            if phase == 0:
                assert phase == 0 and event == 21 + len(completed)
                phase = event
                owners = []
                sampled = set()
                starts = resumes = 0
            else:
                assert event == phase + 100 and owners
                unwound = phase < 33 or (phase - 33) % 3 == 2
                if unwound:
                    assert starts == 1 and resumes > 0
                    assert len(retired) == len(owners), f"owner not checked during unwind in case {phase}"
                else:
                    assert starts == resumes == 0
                    for address, length, found in owners:
                        assert address + length <= stack
                        body = memory(address, length)
                        assert not any(item in body for item in found), f"retired owner residue in case {phase}"
                assert 0 < stack - floor <= 128 * 1024
                # Include a fixed window below the observed unwind checkpoints.
                # The process stack mapping bounds are guaranteed by the fixture's stack use.
                abandoned = memory(floor - 4096, stack - floor + 4096)
                if phase == 21 and not arm:
                    print(f"case 21 catch input stack offsets: {stack_candidates(stack, input_sample, input_address)}", flush=True)
                for owner_index, (address, _, found) in enumerate(owners):
                    for sample, offset in found.items():
                        location = abandoned.find(sample)
                        assert location < 0, (
                            f"catch stack residue in case {phase}, owner {owner_index}, offset {offset:#x}, "
                            f"stack displacement {floor - 4096 + location - address:+#x}"
                        )
                assert sampled.isdisjoint(saved_state(arm, gdb.selected_frame())), (
                    f"saved-register residue at catch in case {phase}"
                )
                completed.append(phase)
                phase = 0
        elif stop == "input":
            if phase == 21 and not arm:
                stage, address, length = (word(arg) for arg in args[:3])
                assert length == 32 and stage in (0, 1)
                if stage == 0:
                    input_address = address
                    input_sample = memory(address, 8)
                else:
                    assert address == input_address and memory(address, 8) == input_sample
                print(f"case 21 PRF block {stage} input stack offsets: {stack_candidates(stack, input_sample, input_address)}", flush=True)
        elif stop == "owner":
            assert phase and not owners and starts == 0
            a, alen, b, blen = (word(arg) for arg in args)
            ranges = [(a, alen)] + ([(b, blen)] if b else [])
            assert bool(b) == (phase >= 33 or (phase - 21) % 6 >= 4)
            chacha = phase in (26, 32) or 39 <= phase <= 44 or 57 <= phase <= 68 or 75 <= phase <= 80 or 105 <= phase <= 128 or 141 <= phase <= 152 or phase >= 201
            if chacha:
                # The ChaCha core begins with the public 16-byte constant.
                # Its 8-byte windows at 0, 4 and 8 contain no keyed byte.
                assert blen >= 64 and memory(b, 16) == b"expand 32-byte k"
            owners = [(address, length, fingerprints(
                address, length,
                {0, 4, 8} if chacha and index == 1 else frozenset(),
            )) for index, (address, length) in enumerate(ranges)]
            sampled = set().union(*(found for _, _, found in owners))
            retired = set()
            floor = stack
            if phase == 21 and not arm:
                candidate_sample = memory(a + 0x40, 8)
                print(f"case 21 owner matches input: {candidate_sample == input_sample}; input stack offsets: {stack_candidates(stack, input_sample, input_address)}", flush=True)
        elif phase and owners:
            floor = min(floor, stack)
            if phase == 21 and not arm:
                print(f"case 21 {stop} input stack offsets: {stack_candidates(stack, input_sample, input_address)}", flush=True)
            if stop == "raise":
                starts += 1
            else:
                resumes += 1
                for address, length, found in owners:
                    if address + length <= stack and address not in retired:
                        body = memory(address, length)
                        assert not any(item in body for item in found), f"retired owner residue in case {phase}"
                        assert set(found).isdisjoint(saved_state(arm, gdb.selected_frame())), (
                            f"saved-register residue in case {phase}"
                        )
                        retired.add(address)

    assert [(case, event) for case, event, _ in measured] == [
        (case, event) for case in (35, 38, 41, 44) for event in (201, 203)]
    assert exits == [0] and completed == list(range(21, 249))
    print("PASS transitive rekey unwind: pinned runtime, retired owners, stack and saved registers on 12 prior faults and 216 inbound opens")


main()
