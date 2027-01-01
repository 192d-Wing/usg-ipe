"""Record observed runtime files for an already verified local x86-64 ELF."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

loader = Path("/lib64/ld-linux-x86-64.so.2")
exe = Path(sys.argv[1]).resolve(strict=True)
output = subprocess.check_output([loader, "--list", exe], text=True,
                                 env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
paths = {loader.resolve(strict=True)}
for line in output.splitlines():
    if line.strip().startswith("linux-vdso.so.1 "):
        continue
    resolved = Path(line.split("=>")[-1].strip().split(" (")[0])
    if not resolved.is_absolute():
        raise SystemExit("unresolved runtime dependency")
    paths.add(resolved.resolve(strict=True))
if len(paths) < 2:
    raise SystemExit("missing shared runtime")
print(json.dumps({str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in paths}, sort_keys=True, indent=2))
