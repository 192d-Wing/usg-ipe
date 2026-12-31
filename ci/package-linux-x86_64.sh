#!/usr/bin/env bash
set -euo pipefail

out=${1:?usage: bash ci/package-linux-x86_64.sh output-directory [target]}
target=${2:-x86_64-unknown-linux-gnu}
case "$target" in
    x86_64-unknown-linux-gnu) target_linker=${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:-} ;;
    aarch64-unknown-linux-gnu) target_linker=${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-} ;;
    *) echo "Unsupported Linux production target: $target" >&2; exit 2 ;;
esac
target_dir=${CARGO_TARGET_DIR:-target}
objcopy=${OBJCOPY:-objcopy}
objdump=${OBJDUMP:-objdump}

mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cargo rustc --locked --offline --profile production --target "$target" --lib \
    --crate-type dylib --message-format=json-render-diagnostics \
    -- -C prefer-dynamic -C link-arg=-Wl,--build-id=uuid > "$work/cargo.json"
linked_elf=$target_dir/$target/production/libusg_ipe.so

"$objcopy" --only-keep-debug "$linked_elf" "$out/libusg_ipe.so.debug"
"$objcopy" --strip-debug --add-gnu-debuglink="$out/libusg_ipe.so.debug" \
    "$linked_elf" "$out/libusg_ipe.so"

# Compare build IDs and verify that packaging preserved the executable code.
"$objcopy" --dump-section ".note.gnu.build-id=$work/linked.id" "$linked_elf" "$work/linked.so"
"$objcopy" --dump-section ".note.gnu.build-id=$work/packaged.id" "$out/libusg_ipe.so" "$work/packaged.so"
"$objcopy" --dump-section ".note.gnu.build-id=$work/debug.id" "$out/libusg_ipe.so.debug" "$work/debug.so"
cmp "$work/linked.id" "$work/packaged.id"
cmp "$work/linked.id" "$work/debug.id"
"$objcopy" --dump-section ".text=$work/linked.text" "$linked_elf" "$work/linked.so"
"$objcopy" --dump-section ".text=$work/packaged.text" "$out/libusg_ipe.so" "$work/packaged.so"
cmp "$work/linked.text" "$work/packaged.text"

"$objdump" -p "$out/libusg_ipe.so" > "$out/library-dependencies.txt"
std_name=$(awk '$1 == "NEEDED" && $2 ~ /^libstd-.*\.so$/ { print $2 }' "$out/library-dependencies.txt")
test -n "$std_name"
std_dir=$(rustc --print target-libdir --target "$target")
cp "$std_dir/$std_name" "$out/"

# Link a separate Rust consumer and check its dynamic dependency.
python3 - "$work/cargo.json" > "$work/dependency-dirs" <<'PY'
import json
from pathlib import Path
import sys

with open(sys.argv[1]) as messages:
    paths = {
        str(Path(filename).parent)
        for message in map(json.loads, messages)
        if message["reason"] == "compiler-artifact"
        if message["target"]["name"] != "usg_ipe"
        for filename in message["filenames"]
        if filename.endswith((".rlib", ".rmeta", ".so", ".dylib"))
    }
print("\n".join(sorted(paths)))
PY
dependency_paths=()
while IFS= read -r directory; do
    dependency_paths+=(-L "dependency=$directory")
done < "$work/dependency-dirs"
linker=()
if [[ -n $target_linker ]]; then
    linker=(-C "linker=$target_linker")
fi
rustc --edition=2024 --target "$target" -C opt-level=3 -C prefer-dynamic "${linker[@]}" \
    "${dependency_paths[@]}" --extern "usg_ipe=$out/libusg_ipe.so" \
    ci/linked-provider-check.rs -o "$out/linked-provider-check"
"$objdump" -p "$out/linked-provider-check" > "$out/check-dependencies.txt"
grep -Eq '^[[:space:]]*NEEDED[[:space:]]+libusg_ipe\.so[[:space:]]*$' "$out/check-dependencies.txt"

# Compile the documented reference host separately so its callback and SAD
# instantiations are present in the executable that consumes the packaged ELF.
libc_rlib=$(python3 - "$work/cargo.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as messages:
    libraries = {
        filename
        for entry in map(json.loads, messages)
        if entry["reason"] == "compiler-artifact" and entry["target"]["name"] == "libc"
        for filename in entry["filenames"]
        if filename.endswith(".rlib")
    }
library, = libraries
print(library)
PY
)
rustc --edition=2024 --crate-name reference_host --target "$target" \
    -C opt-level=3 -C debuginfo=2 -C prefer-dynamic -C link-arg=-Wl,--build-id=uuid \
    -C link-arg=-Wl,--export-dynamic-symbol=getrandom -C link-arg=-Wl,--export-dynamic-symbol=free \
    -D warnings "${linker[@]}" "${dependency_paths[@]}" \
    --extern "usg_ipe=$out/libusg_ipe.so" --extern "libc=$libc_rlib" \
    ci/reference-host.rs -o "$work/host-keymat-check"
"$objcopy" --only-keep-debug "$work/host-keymat-check" "$out/host-keymat-check.debug"
"$objcopy" --strip-debug --add-gnu-debuglink="$out/host-keymat-check.debug" \
    "$work/host-keymat-check" "$out/host-keymat-check"
"$objdump" -p "$out/host-keymat-check" > "$out/host-keymat-dependencies.txt"
"$objdump" --syms "$out/host-keymat-check" | awk '$NF == "rekey_erasure_marker" { print $1 }' \
    > "$out/rekey-erasure-marker-offset.txt"
test "$(wc -l < "$out/rekey-erasure-marker-offset.txt")" -eq 1
"$objdump" --syms "$out/host-keymat-check" | awk '$NF == "rekey_unwind_owner" { print $1 }' \
    > "$out/rekey-unwind-owner-offset.txt"
test "$(wc -l < "$out/rekey-unwind-owner-offset.txt")" -eq 1
"$objdump" --syms "$out/host-keymat-check" | awk '$NF == "rekey_prf_input_marker" { print $1 }' \
    > "$out/rekey-prf-input-marker-offset.txt"
test "$(wc -l < "$out/rekey-prf-input-marker-offset.txt")" -eq 1
# Pin the loaded Rust standard library, unwinder, C runtime and ELF loader.
: > "$out/unwind-runtime.txt"
while read -r library; do
    name=$(basename "$library")
    case "$name" in
        libstd-*.so)
            hash=$(sha256sum "$library" | awk '{ print $1 }')
            printf '%s sha256:%s\n' "$name" "$hash" >> "$out/unwind-runtime.txt"
            ;;
        libc.so.6|libgcc_s.so.1|ld-linux*.so.*)
            id=$(readelf -n "$library" | awk '/Build ID:/ { print $3 }')
            test -n "$id"
            printf '%s %s\n' "$name" "$id" >> "$out/unwind-runtime.txt"
            if [[ "$name" == libgcc_s.so.1 ]]; then
                for symbol in _Unwind_RaiseException _Unwind_Resume; do
                    readelf --dyn-syms --wide "$library" |
                        awk -v symbol="$symbol" '$NF ~ ("^" symbol "@@") { print $2 }'
                done > "$out/unwind-runtime-offsets.txt"
            fi
            ;;
    esac
done < <(LD_LIBRARY_PATH="$(realpath "$out")" ldd "$out/host-keymat-check" |
    awk '$2 == "=>" && $3 ~ /^\// { print $3; next } $1 ~ /^\// {print $1}' | sort -u)
test "$(wc -l < "$out/unwind-runtime.txt")" -eq 4
test "$(wc -l < "$out/unwind-runtime-offsets.txt")" -eq 2
grep -Eq '^[[:space:]]*NEEDED[[:space:]]+libusg_ipe\.so[[:space:]]*$' "$out/host-keymat-dependencies.txt"
for section in .note.gnu.build-id .text .eh_frame .gcc_except_table; do
    "$objcopy" --dump-section "$section=$work/host-original$section" \
        "$work/host-keymat-check" "$work/host-original.elf"
    "$objcopy" --dump-section "$section=$work/host-packaged" \
        "$out/host-keymat-check" "$work/host-packaged.elf"
    cmp "$work/host-original$section" "$work/host-packaged"
done
"$objcopy" --dump-section ".note.gnu.build-id=$work/host-debug" \
    "$out/host-keymat-check.debug" "$work/host-debug.elf"
cmp "$work/host-debug" "$work/host-original.note.gnu.build-id"

"$objdump" --syms --demangle "$out/libusg_ipe.so" > "$out/symbols.txt"
hash_feature=clmul
if [[ "$target" == aarch64-* ]]; then hash_feature=pmull; fi
for symbol in "polyval::backend::intrinsics::intrinsics_impl::$hash_feature::STORAGE" \
              polyval_portable_block polyval_portable_return; do
    awk -v symbol="$symbol" '$NF == symbol { print $1 }' "$out/symbols.txt"
done > "$out/portable-ghash-offsets.txt"
test "$(wc -l < "$out/portable-ghash-offsets.txt")" -eq 3
cp ci/portable-ghash-check.py "$out/"
cp ci/ml-dsa-attempt-check.py ci/rekey-erasure-check.py ci/transitive-unwind-check.py "$out/"
"$objdump" --disassemble --demangle "$out/libusg_ipe.so" > "$out/disassembly.txt"
"$objdump" --disassemble --demangle --no-show-raw-insn "$out/libusg_ipe.so" |
    python3 ci/check-signing-leaves.py > "$out/signing-leaf-audit.txt"
# This probe calls the local leaf in the packaged ELF by its symbol offset.
# It reads the just-returned scratch frame and registers before any other call.
awk '$NF == "keccak::backends::scrubbed::keccak_p1600_leaf" { print $1 }' \
    "$out/symbols.txt" > "$out/keccak-leaf-offset.txt"
test "$(wc -l < "$out/keccak-leaf-offset.txt")" -eq 1
for symbol in sha2::sha256::scrubbed::portable_leaf \
              sha2::sha256::scrubbed::hardware_leaf sha2::consts::SHA256_RK; do
    awk -v symbol="$symbol" '$NF == symbol { print $1 }' "$out/symbols.txt"
done > "$out/sha256-leaf-offsets.txt"
test "$(wc -l < "$out/sha256-leaf-offsets.txt")" -eq 3
sha512_hardware=sha2::sha512::scrubbed::hardware_leaf
if [[ $target == x86_64-* ]]; then sha512_hardware=sha2::sha512::scrubbed::portable_leaf; fi
for symbol in sha2::sha512::scrubbed::portable_leaf "$sha512_hardware"; do
    awk -v symbol="$symbol" '$NF == symbol { print $1 }' "$out/symbols.txt"
done > "$out/sha512-leaf-offsets.txt"
test "$(wc -l < "$out/sha512-leaf-offsets.txt")" -eq 2
for leaf in write_hint_leaf finish_hint_leaf; do
    awk -v symbol="module_lattice::ml_dsa_hint::$leaf" '$NF == symbol { print $1 }' "$out/symbols.txt"
done > "$out/ml-dsa-hint-offsets.txt"
test "$(wc -l < "$out/ml-dsa-hint-offsets.txt")" -eq 2
awk '$NF == "ml_kem::algebra::scrubbed::ntt_leaf" { print $1 }' \
    "$out/symbols.txt" > "$out/ml-kem-ntt-offset.txt"
test "$(wc -l < "$out/ml-kem-ntt-offset.txt")" -eq 1
awk '$NF == "ipe_field_arithmetic" { print $1 }' \
    "$out/symbols.txt" > "$out/curve-leaf-offset.txt"
test "$(wc -l < "$out/curve-leaf-offset.txt")" -eq 1
awk '$NF == "ml_kem::algebra::scrubbed::base_accumulate_leaf" { print $1 }' \
    "$out/symbols.txt" > "$out/ml-kem-arithmetic-offset.txt"
test "$(wc -l < "$out/ml-kem-arithmetic-offset.txt")" -eq 1
for leaf in absorb_g_leaf split_g_leaf; do
    awk -v symbol="ml_kem::crypto::g::$leaf" '$NF == symbol { print $1 }' "$out/symbols.txt"
done > "$out/ml-kem-g-offsets.txt"
test "$(wc -l < "$out/ml-kem-g-offsets.txt")" -eq 2
if [[ $(uname -m)-unknown-linux-gnu == "$target" ]]; then
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
        ci/keccak-leaf-check.c ci/keccak-leaf-probe.S ci/ml-kem-g-probe.S -ldl -o "$out/keccak-leaf-check"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
        ci/sha256-leaf-check.c ci/sha256-leaf-probe.S -ldl -o "$out/sha256-leaf-check"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
        ci/sha512-leaf-check.c ci/sha512-leaf-probe.S -ldl -o "$out/sha512-leaf-check"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
        ci/ml-dsa-hint-check.c ci/ml-dsa-hint-probe.S -ldl -o "$out/ml-dsa-hint-check"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
        ci/ml-kem-ntt-check.c ci/ml-kem-ntt-probe.S -ldl -o "$out/ml-kem-ntt-check"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
        ci/curve-leaf-check.c ci/curve-leaf-probe.S -ldl -o "$out/curve-leaf-check"
    "${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror \
        ci/ml-kem-arithmetic-check.c ci/ml-kem-arithmetic-probe.S -ldl -o "$out/ml-kem-arithmetic-check"
fi
{
    git rev-parse HEAD
    rustc -vV
    cargo -V
    "$objcopy" --version
    "$objdump" --version
    printf 'target=%s\nprofile=production\nRUSTFLAGS=%s\n' "$target" "${RUSTFLAGS:-}"
    printf 'GNU build-id note: '
    od -An -v -tx1 "$work/packaged.id" | tr -d ' \n'
    printf '\n'
    printf 'Reference host GNU build-id note: '
    od -An -v -tx1 "$work/host-debug" | tr -d ' \n'
    printf '\n'
    sha256sum Cargo.lock
} > "$out/build.txt"
(
    cd "$out"
    files=(libusg_ipe.so libusg_ipe.so.debug "$std_name" linked-provider-check keccak-leaf-offset.txt sha256-leaf-offsets.txt sha512-leaf-offsets.txt ml-dsa-hint-offsets.txt ml-kem-ntt-offset.txt curve-leaf-offset.txt ml-kem-arithmetic-offset.txt ml-kem-g-offsets.txt signing-leaf-audit.txt ml-dsa-attempt-check.py rekey-erasure-check.py rekey-erasure-marker-offset.txt disassembly.txt symbols.txt)
    files+=(transitive-unwind-check.py rekey-unwind-owner-offset.txt rekey-prf-input-marker-offset.txt unwind-runtime.txt unwind-runtime-offsets.txt)
    files+=(host-keymat-check host-keymat-check.debug host-keymat-dependencies.txt portable-ghash-offsets.txt portable-ghash-check.py)
    if [[ -f keccak-leaf-check ]]; then files+=(keccak-leaf-check); fi
    if [[ -f sha256-leaf-check ]]; then files+=(sha256-leaf-check); fi
    if [[ -f sha512-leaf-check ]]; then files+=(sha512-leaf-check); fi
    if [[ -f ml-dsa-hint-check ]]; then files+=(ml-dsa-hint-check); fi
    if [[ -f ml-kem-ntt-check ]]; then files+=(ml-kem-ntt-check); fi
    if [[ -f curve-leaf-check ]]; then files+=(curve-leaf-check); fi
    if [[ -f ml-kem-arithmetic-check ]]; then files+=(ml-kem-arithmetic-check); fi
    sha256sum "${files[@]}" > SHA256SUMS
)
