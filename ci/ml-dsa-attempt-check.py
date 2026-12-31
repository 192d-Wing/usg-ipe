"""Inspect attempt decisions and owner destruction in the exact linked ELF."""

import gdb
import pathlib
import re

gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("set disable-randomization off")
gdb.execute("set print frame-arguments none")
gdb.execute("start")
arch = gdb.selected_frame().architecture().name()
if arch.startswith("aarch64"):
    owner_register, result_register = "$x0", "$x0 & 255"
else:
    assert arch.startswith("i386:x86-64"), arch
    owner_register, result_register = "$rdi", "$al"

package = pathlib.Path("libusg_ipe.so").resolve()
symbols = pathlib.Path("symbols.txt").read_text()


def package_base():
    mappings = [
        line.split()
        for line in gdb.execute("info proc mappings", to_string=True).splitlines()
        if line.endswith(str(package))
    ]
    base, = (int(mapping[0], 16) for mapping in mappings if int(mapping[3], 16) == 0)
    return base


def instruction(pattern):
    match, = re.findall(r"^([0-9a-f]+)\s+.*" + pattern + "$", symbols, re.MULTILINE)
    return package_base() + int(match, 16)


def register(name):
    return int(gdb.parse_and_eval(name))


class Attempt:
    def __init__(self, size):
        self.size = size
        self.observed = [0, 0]
        self.active = None


def run_attempt(attempt):
    assert attempt.active is None, "previous attempt skipped destruction"
    address = register(owner_register)
    gdb.execute("finish", to_string=True)
    decision = register(result_register)
    assert decision in (0, 1), "invalid attempt decision"
    attempt.active = (address, decision)


def check_wipe(attempt):
    address, decision = attempt.active
    assert address == register(owner_register)
    inferior = gdb.selected_inferior()
    assert any(inferior.read_memory(address, attempt.size).tobytes())
    gdb.execute("finish", to_string=True)
    assert not any(inferior.read_memory(address, attempt.size).tobytes())
    attempt.observed[decision] += 1
    attempt.active = None


def check():
    attempts = {}
    breakpoints = {}
    for parameter, size in [(65, 26160), (87, 34880)]:
        attempt = Attempt(size)
        attempts[parameter] = attempt
        name = f"ml_dsa::signing::attempt::Attempt<ml_dsa::MlDsa{parameter}>"
        for symbol, action in [
            (f"<{name}>::run", run_attempt),
            (f"<{name} as zeroize::Zeroize>::zeroize", check_wipe),
        ]:
            address = instruction(re.escape(symbol))
            gdb.Breakpoint(f"*{address:#x}", internal=True).silent = True
            breakpoints[address] = (action, attempt)

    exits = []
    gdb.events.exited.connect(lambda event: exits.append(getattr(event, "exit_code", None)))
    while not exits:
        gdb.execute("continue", to_string=True)
        if not exits:
            action, attempt = breakpoints[register("$pc")]
            action(attempt)
    assert exits == [0], f"fixture did not exit normally: {exits}"
    for parameter, attempt in attempts.items():
        rejected, accepted = attempt.observed
        assert attempt.active is None and accepted == 8 and rejected > 0
        print(f"ML-DSA-{parameter} attempt owner erased on {accepted} accepts and {rejected} rejects")


check()

# Exercise the stackless sampler under a second run so the attempt-owner
# breakpoints cannot interrupt either probe. Both runs use synthetic seeds.
for breakpoint in gdb.breakpoints() or ():
    breakpoint.delete()
gdb.execute("start")


def check_sample_steps():
    address = instruction(r"module_lattice::ml_dsa_arithmetic::challenge_step_leaf")
    gdb.Breakpoint(f"*{address:#x}", internal=True).silent = True
    if arch.startswith("aarch64"):
        arguments = ("$x0", "$x1", "$x2", "$x3 & 0xffffffff", "$x4 & 0xffffffff")
        registers = ("$x5", "$x6", "$x7")
        flags, mask, public_flags = "$cpsr", 0xF0000000, 0x60000000
    else:
        arguments = ("$rdi", "$rsi", "$rdx", "$ecx", "$r8d")
        registers = ("$r9", "$r10", "$r11")
        flags, mask, public_flags = "$eflags", 0x8D5, 0x44
    accepts = [0, 0]
    rejects = 0
    exits = []
    gdb.events.exited.connect(lambda event: exits.append(getattr(event, "exit_code", None)))
    while not exits:
        gdb.execute("continue", to_string=True)
        if exits:
            break
        assert register("$pc") == address
        row, candidate, signs, position, bit = map(register, arguments)
        inferior = gdb.selected_inferior()
        index = inferior.read_memory(candidate, 1).tobytes()[0]
        sign = (inferior.read_memory(signs + bit // 8, 1).tobytes()[0] >> (bit % 8)) & 1
        expected = bytearray(inferior.read_memory(row, 1024))
        if index <= position:
            expected[4 * position:4 * position + 4] = expected[4 * index:4 * index + 4]
            expected[4 * index:4 * index + 4] = (8380416 if sign else 1).to_bytes(4, "little")
            accepts[sign] += 1
        else:
            rejects += 1
        if arch.startswith("aarch64"):
            ret = register("$x30")
        else:
            ret = int.from_bytes(inferior.read_memory(register("$rsp"), 8).tobytes(), "little")
        gdb.Breakpoint(f"*{ret:#x}", internal=True, temporary=True).silent = True
        gdb.execute("continue", to_string=True)
        assert register("$pc") == ret
        assert register(result_register) == int(index <= position)
        assert all(register(reg) == 0 for reg in registers)
        assert register(flags) & mask == public_flags
        assert inferior.read_memory(candidate, 1).tobytes() == b"\x00"
        assert inferior.read_memory(row, 1024).tobytes() == expected
    assert exits == [0] and all(accepts) and rejects
    print(f"SampleInBall cleared candidate, registers and flags on {sum(accepts)} accepts and {rejects} rejects")


check_sample_steps()
