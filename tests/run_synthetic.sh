#!/usr/bin/env bash
# Synthetic regression test on Mono, no game files needed.
#   tests/run_synthetic.sh [scenario ids...]     e.g. tests/run_synthetic.sh 2 3 10b
#   JOBS=n          parallel processes (default 3)
#   SYNTH_OUT=dir   build/work directory (default: a temporary one, removed afterwards)
#   SRC_DIR=dir     take the installer sources from another directory
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="${SRC_DIR:-$root/src}"
jobs="${JOBS:-3}"
for t in mcs mono; do
    command -v "$t" >/dev/null || { echo "ERROR: $t not found (install mono-devel)" >&2; exit 2; }
done

if [ -n "${SYNTH_OUT:-}" ]; then
    out="$SYNTH_OUT"
    mkdir -p "$out"
else
    out="$(mktemp -d)"
    trap 'rm -rf "$out"' EXIT
fi
rm -rf "$out/claims" "$out"/work.* "$out"/log.*
mkdir -p "$out/claims"
exe="$out/SyntheticPatchTests.exe"

# src/Aot3*.cs = every installer source except the GUI and the build-time packer
mcs -langversion:5 -codepage:utf8 -optimize+ -debug -nologo -target:exe -out:"$exe" \
    -r:System.IO.Compression.dll -r:System.IO.Compression.FileSystem.dll \
    "$src"/Aot3*.cs "$root/tests/SyntheticPatchTests.cs"

known="$(mono "$exe" --list)"
ids=("$@")
[ ${#ids[@]} -gt 0 ] || mapfile -t ids <<<"$known"
for id in "${ids[@]}"; do
    grep -qxF -- "$id" <<<"$known" || { echo "ERROR: unknown scenario: $id" >&2; exit 2; }
done
expected="$(printf '%s\n' "${ids[@]}" | sort -u | wc -l)"
[ "$jobs" -le "$expected" ] || jobs="$expected"

SECONDS=0
pids=()
for ((i = 1; i <= jobs; i++)); do
    mono --debug "$exe" "$root/translations" "$out/claims" "$out/work.$i" "${ids[@]}" > >(tee "$out/log.$i") 2>&1 &
    pids+=($!)
done
rc=0
for p in "${pids[@]}"; do wait "$p" || rc=1; done
sleep 0.2 # let tee finish

# A worker that crashed must not look like a success: every requested scenario has to report PASS
passed="$(cat "$out"/log.* | grep -c '^PASS' || true)"
echo "$passed/$expected passed in ${SECONDS} s"
[ "$passed" -eq "$expected" ] || rc=1
exit "$rc"
