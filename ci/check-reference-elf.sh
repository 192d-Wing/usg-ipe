#!/usr/bin/env bash
set -euo pipefail

cd "${1:?usage: bash ci/check-reference-elf.sh package-directory}"
sha256sum --check --strict SHA256SUMS >/dev/null
printf 'Build source: '
head -n 1 build.txt

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for elf in host-keymat-check libusg_ipe.so; do
    id=$(readelf -n "$elf" | awk '/Build ID:/ {print $3}')
    test -n "$id"
    test "$id" = "$(readelf -n "$elf.debug" | awk '/Build ID:/ {print $3}')"
    objcopy --dump-section ".gnu_debuglink=$work/debuglink" "$elf" "$work/elf"
    python3 - "$work/debuglink" "$elf.debug" <<'PY'
from pathlib import Path
import struct
import sys
import zlib

section = Path(sys.argv[1]).read_bytes()
debug_file = Path(sys.argv[2])
name, separator, _ = section.partition(b"\0")
assert separator and name == debug_file.name.encode()
offset = (len(name) + 4) & ~3
assert len(section) == offset + 4
(crc,) = struct.unpack_from("<I", section, offset)
assert crc == zlib.crc32(debug_file.read_bytes())
print(f"{debug_file.name} debug-link CRC {crc:08x}")
PY
    printf '%s GNU build ID %s\n' "$elf" "$id"
    sha256sum "$elf" "$elf.debug"
done

LD_LIBRARY_PATH="$PWD" ldd ./host-keymat-check | grep -F "libusg_ipe.so => $PWD/libusg_ipe.so ("
LD_LIBRARY_PATH="$PWD" ./host-keymat-check lifecycle
LD_LIBRARY_PATH="$PWD" ./host-keymat-check rollback-and-unwind
LD_LIBRARY_PATH="$PWD" ./host-keymat-check ppk
LD_LIBRARY_PATH="$PWD" ./host-keymat-check secret-constructors
LD_LIBRARY_PATH="$PWD" ./host-keymat-check peer-config
LD_LIBRARY_PATH="$PWD" ./host-keymat-check owned-keymat
LD_LIBRARY_PATH="$PWD" ./host-keymat-check auth-scratch
LD_LIBRARY_PATH="$PWD" ./host-keymat-check nonce-paths
LD_LIBRARY_PATH="$PWD" ./host-keymat-check plaintext-paths
LD_LIBRARY_PATH="$PWD" ./host-keymat-check esp-scratch
LD_LIBRARY_PATH="$PWD" ./host-keymat-check followup-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check create-reply-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check create-request-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check followup-request-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check rekey-link-rejection
LD_LIBRARY_PATH="$PWD" ./host-keymat-check inbound-kex-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check final-rekey-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check initiator-final-rekey-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check child-delete-unwind
LD_LIBRARY_PATH="$PWD" ./host-keymat-check skeyseed-width
LD_LIBRARY_PATH="$PWD" ./host-keymat-check intermediate-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check init-prf-rollback
LD_LIBRARY_PATH="$PWD" ./host-keymat-check cookie-prf-width
LD_LIBRARY_PATH="$PWD" ./host-keymat-check auth-identity-mac
LD_LIBRARY_PATH="$PWD" ./host-keymat-check peer-relocation
LD_LIBRARY_PATH="$PWD" ./host-keymat-check schedule-inputs
LD_LIBRARY_PATH="$PWD" ./linked-provider-check --exercise-rekey-schedule
