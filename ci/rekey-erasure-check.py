"""Read original secret destinations in the matching ELF; never print key bytes."""
import os
import pathlib
import re

import gdb


# Demanglers can render LLVM's ThinLTO suffix with or without parentheses.
# Remove only that suffix and still require a unique section and call site.
DISASSEMBLY = re.sub(
    r"(?: \(\.llvm\.[0-9]+\)|\.llvm\.[0-9]+)(?=[>+])",
    "",
    pathlib.Path("disassembly.txt").read_text(),
)


def base_of(filename):
    rows = (
        line.split()
        for line in gdb.execute("info proc mappings", to_string=True).splitlines()
        if line.endswith(str(pathlib.Path(filename).resolve()))
    )
    base, = (int(row[0], 16) for row in rows if int(row[3], 16) == 0)
    return base


def instructions(name):
    sections = re.findall(
        r"^[0-9a-f]+ <<" + re.escape(name) + r">:\n(.*?)(?=^\s*$)",
        DISASSEMBLY,
        re.MULTILINE | re.DOTALL,
    )
    assert len(sections) == 1, f"{name}: expected one section, found {len(sections)}"
    section = sections[0]
    return [(int(address, 16), text) for address, text in
            re.findall(r"^ +([a-f0-9]+):([^\n]+)$", section, re.MULTILINE)]


def call_and_return(caller, *callees):
    entries = instructions(caller)
    matches = [i for i, (_, text) in enumerate(entries)
               if re.search(r"\b(?:bl|callq?)\s+", text)
               and any(callee in text for callee in callees)]
    assert len(matches) == 1, f"{caller} → {callees}: expected one call, found {len(matches)}"
    index = matches[0]
    after = entries[index + 1][0] if index + 1 < len(entries) else None
    return entries[index][0], after


def register(name):
    return int(gdb.parse_and_eval("$" + name))


def data(address, size):
    return gdb.selected_inferior().read_memory(address, size).tobytes()


def registers_zero(arm, mode):
    # Register casts use GDB's target vector views. Never include values in errors.
    if arm:
        gp = [f"x{i}" for i in range(18)]
        vectors = [f"v{i}.d.u[{lane}]" for i in range(32)
                   for lane in ((1,) if 8 <= i <= 15 else (0, 1))]
    else:
        gp = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
        assert mode in (0, 1, 2)
        prefix, lanes = [("xmm", 2), ("ymm", 4), ("zmm", 8)][mode]
        # In AVX-512 mode inspect all lanes, including ZMM16–31 and opmasks.
        vectors = [f"{prefix}{i}.v{lanes}_int64[{lane}]"
                   for i in range(32 if mode == 2 else 16) for lane in range(lanes)]
        if mode == 2:
            gp += [f"k{i}" for i in range(8)]
    for name in gp + vectors:
        assert register(name) == 0, f"nonzero register after boundary cleanup: {name}"


def main():
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set disable-randomization off")
    gdb.execute("set print frame-arguments none")
    gdb.execute("start", to_string=True)

    arch = gdb.selected_frame().architecture().name()
    arm = arch.startswith("aarch64")
    if arm:
        phase_reg, output_reg, size_reg, successor_reg = "x0", "x4", "x5", "x5"
    else:
        assert arch.startswith("i386:x86-64"), arch
        phase_reg, output_reg, size_reg, successor_reg = "rdi", "r8", "r9", "r9"

    addr_reg, stack_reg = ("x1", "sp") if arm else ("rsi", "rsp")
    base = base_of("libusg_ipe.so")
    complete = "usg_ipe::ike_fsm::PeerState>::complete"
    child = "usg_ipe::schedule::Schedule>::child_into"
    expand = "usg_ipe::schedule::Schedule>::expand"
    keys_into = "usg_ipe::schedule::Schedule>::keys_into"
    rekey = "usg_ipe::schedule::Schedule>::rekey_into"
    crypt = "usg_ipe::ike_fsm::PacketKeys>::crypt"
    clear, = re.findall(r"^([a-f0-9]+) <aes::exit_registers::native::clear>:", DISASSEMBLY, re.MULTILINE)
    clear_block = DISASSEMBLY.split(f"{clear} <aes::exit_registers::native::clear>:", 1)[1]
    clear_ret, = (int(address, 16) for address in re.findall(
        r"^ +([a-f0-9]+):[^\n]*\bretq?\s*$", clear_block.split("\n\n", 1)[0], re.MULTILINE))
    expand_code, crypt_code = instructions(expand), instructions(crypt)
    child_output, _ = call_and_return(child, "Schedule>::expand>")
    _, child_error = call_and_return(complete, "Schedule>::child_into>")
    child_unwind, _ = call_and_return(child, "_Unwind_Resume@plt")
    # rekey_traffic_into forwards the same mutable Keys destination as
    # rekey_into. The wrapper can remain out of line in the final ELF.
    successor_output, _ = call_and_return(
        complete, "Schedule>::rekey_into>", "Schedule>::rekey_traffic_into>"
    )

    rekey_block, _ = call_and_return(keys_into, "Schedule>::expand>")
    _, rekey_error = call_and_return(rekey, "Schedule>::keys_into>")
    rekey_unwind, _ = call_and_return(keys_into, "_Unwind_Resume@plt")

    # Use matching DWARF for the outer layout. The compiled Secret inline
    # variant has tag/length metadata followed by 128 bytes at offset 16.
    keys = gdb.lookup_type("usg_ipe::schedule::Keys")
    offsets = {field.name: field.bitpos // 8 for field in keys.fields()}
    assert all(name in offsets for name in ("d", "ei", "er"))
    secret = gdb.lookup_type("usg_ipe::crypto::Secret")
    assert secret.sizeof == 144 and len(set(offsets.values())) == 5

    marker = base_of("host-keymat-check") + int(
        pathlib.Path("rekey-erasure-marker-offset.txt").read_text(), 16
    )
    stops = {
        marker: "marker",
        base + child_output: "child_output",
        base + child_error: "child_error",
        base + child_unwind: "child_unwind",
        base + successor_output: "successor_output",
        base + rekey_block: "rekey_block",
        base + rekey_error: "rekey_error",
        base + rekey_unwind: "rekey_unwind",
        base + expand_code[0][0]: "expand_entry",
        base + crypt_code[0][0]: "crypt_entry",
        base + int(clear, 16): "clear_entry",
        base + clear_ret: "clear_return",
    }
    for address in stops:
        gdb.Breakpoint(f"*{address:#x}", internal=True).silent = True

    require_avx512 = os.environ.get("E1B_REKEY_REQUIRE_AVX512") == "1"
    assert not require_avx512 or not arm
    phase = 0
    slots = []
    completed = []
    exits = []
    gdb.events.exited.connect(lambda event: exits.append(getattr(event, "exit_code", None)))
    while not exits:
        gdb.execute("continue", to_string=True)
        if exits:
            break
        stop = stops[register("pc")]
        if stop == "marker":
            event = register(phase_reg) & 0xFFFFFFFF
            if 1 <= event <= 16:
                assert phase == 0 and event == len(completed) + 1
                phase = event
                width = 48 if phase <= 8 else 64
                kind = ((phase - 1) // 2) % 4
                unwind = phase % 2 == 0
                code = crypt_code if kind == 1 else expand_code
                slots = []
                fault_seen = wiped = registers_wiped = False
                stack_top = clear_boundary = None
            elif event == 100:
                assert phase and not fault_seen and stack_top is not None
                fault_output = register(addr_reg)
                if kind != 1:
                    (slot, length), = slots
                    assert length == (width + 72 if kind == 3 else 72)
                    first = data(slot, width)
                    second = data(fault_output, width)
                    assert any(first) and any(second)
                    assert not any(data(slot + width, length - width)), "PRF+ was not partial"
                    fingerprints = [block[i:i + 8] for block in (first, second)
                                    for i in range(0, width, 8)]
                else:
                    assert len(slots) == 3
                    fingerprints = [data(fault_output, 4), data(fault_output, 12)]
                    for slot, length in slots:
                        assert int.from_bytes(data(slot - 8, 8), "little") == length
                        key = data(slot, length)
                        assert any(key) and not any(data(slot + length, 128 - length))
                        fingerprints.extend(key[i:i + 8] for i in range(0, length - 7, 8))
                assert all(any(v) for v in fingerprints)
                fault_seen = True
            elif event == 101:
                assert fault_seen and registers_wiped
                if kind == 1:
                    assert not any(any(data(slot, 128)) for slot, _ in slots), (
                        "successor key bytes survived DELETE rollback"
                    )
                else:
                    assert wiped, "derivation cleanup checkpoint was not reached"
                completed.append(phase)
                phase = 0
            else:
                raise AssertionError("unexpected marker phase")
        elif phase and stop == ("crypt_entry" if kind == 1 else "expand_entry") and not fault_seen:
            stack_top = register(stack_reg)
        elif phase and stop == "clear_entry" and fault_seen and not registers_wiped:
            below_return = register(stack_reg)
            return_pc = register("x30") if arm else int.from_bytes(data(below_return, 8), "little")
            offset = return_pc - base
            if code[0][0] <= offset <= code[-1][0]:
                clear_boundary = (below_return if arm else below_return + 8, register(phase_reg))
        elif phase and stop == "clear_return" and clear_boundary is not None:
            bottom, mode = clear_boundary
            assert stack_top is not None and 0 < stack_top - bottom <= 4096
            output_len = 12 if kind == 1 else width
            assert bottom <= fault_output <= stack_top - output_len
            assert not any(data(fault_output, output_len)), "fault output owner survived cleanup"
            frame = data(bottom, stack_top - bottom)
            assert not any(fragment in frame for fragment in fingerprints), (
                "fault material retained in the audited boundary frame"
            )
            assert not require_avx512 or mode == 2, "qualified run did not select AVX-512 register cleanup"
            registers_zero(arm, mode)
            registers_wiped = True
            clear_boundary = None
        elif phase and kind in (0, 2, 3) and stop == ("rekey_block" if kind == 3 else "child_output"):
            assert not slots
            slots = [(register(output_reg), register(size_reg))]
        elif phase and kind == 1 and stop == "successor_output":
            assert not slots
            destination = register(successor_reg)
            slots = [(destination + offsets[name] + 16, length)
                     for name, length in (("d", width), ("ei", 36), ("er", 36))]
        elif phase and kind != 1 and stop in ("child_error", "child_unwind", "rekey_error", "rekey_unwind"):
            expected = ("rekey" if kind == 3 else "child") + ("_unwind" if unwind else "_error")
            if stop == expected:
                assert fault_seen and not wiped
                assert all(not any(data(slot, length)) for slot, length in slots), (
                    "partial PRF+ output survived rollback"
                )
                wiped = True

    assert exits == [0] and completed == list(range(1, 17)) and phase == 0
    if require_avx512:
        print("PASS all 16 rekey fault boundaries selected AVX-512 register cleanup")
    print("PASS final rekey erasure: original slots, frame scan and volatile registers on 16 faults")


main()
