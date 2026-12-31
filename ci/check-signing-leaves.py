"""Check branchless ML-DSA hint generation in the linked production code."""

import re
import sys

header = re.compile(r"^[0-9a-fA-F]+ <(.+)>:$")
instruction = re.compile(r"^\s*[0-9a-fA-F]+:\s*([a-zA-Z][\w.]*)")
symbols = {
    "module_lattice::ml_dsa_hint::write_hint_leaf",
    "module_lattice::ml_dsa_hint::finish_hint_leaf",
}
symbol = ""
leaves = {}
for line in sys.stdin:
    if match := header.match(line):
        symbol = match[1]
        if symbol in symbols:
            leaves[symbol] = 0
    if symbol not in leaves or not (match := instruction.match(line)):
        continue
    op = match[1].lower()
    leaves[symbol] += 1
    if (
        op.startswith(("j", "loop", "call", "div", "idiv", "b.", "push", "pop"))
        or op in {"b", "bl", "br", "blr", "cbz", "cbnz", "tbz", "tbnz", "udiv", "sdiv", "enter", "leave"}
        or re.search(r"\b(?:rsp|esp|sp)\b", line[match.end():])
    ):
        sys.exit(f"Unexpected instruction in {symbol}: {line.strip()}")

if leaves.keys() != symbols or not all(leaves.values()):
    sys.exit("The production ML-DSA hint leaf is missing or empty")
for symbol, count in leaves.items():
    print(f"{symbol}: {count} instructions, no branch, call, division, or stack traffic")
