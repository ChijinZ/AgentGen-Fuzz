#!/usr/bin/env bash
set -euo pipefail

fixture=$(cd -- "$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")" && pwd)
repo=$(cd -- "$fixture/../.." && pwd)
build="$repo/output/build/lcms"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
sources=("$fixture/driver.cc" "$fixture/main.cc")

[[ $(llvm-config --version) == 20.* ]]
refiner --help >/dev/null
agentgen_tool --help >/dev/null
opencode --version

agentgen_tool verify-driver --target lcms \
    --driver-file "$fixture/driver.cc" --mode compile-only > "$work/verification.json"

binary="$work/lcms"
agentgen-clang++ -g -O0 -I"$build/include" "${sources[@]}" \
    "$build/lib/liblcms2_custom.a" -o "$binary"
MY_DYNAMIC_INFO_FILE="$work/runtime.bin" "$binary"

clang++ -g -O0 -fprofile-instr-generate -fcoverage-mapping -I"$build/include" \
    "${sources[@]}" "$build/lib/liblcms2_cov.a" -o "$work/coverage"
LLVM_PROFILE_FILE="$work/default.profraw" "$work/coverage" >/dev/null
llvm-profdata merge -sparse "$work/default.profraw" -o "$work/default.profdata"
llvm-cov export "$work/coverage" -instr-profile="$work/default.profdata" > "$work/coverage.json"

python3 - "$work" "$binary.staticinfo.json" <<'PY'
import json
from pathlib import Path
import sys

results = Path(sys.argv[1])
metadata = json.loads(Path(sys.argv[2]).read_text())
assert metadata["llvm_version"].startswith("20."), metadata["llvm_version"]
assert metadata["runtime_abi_version"] == 1, metadata["runtime_abi_version"]
with (results / "runtime.bin").open("rb") as bitmap:
    bitmap.seek(1 << 28)
    assert bitmap.read(8) == b"AGSW0001", "missing switch records from the runtime"
verification = json.loads((results / "verification.json").read_text())
assert verification["compilable"], verification.get("error_message")
coverage = json.loads((results / "coverage.json").read_text())
functions = coverage["data"][0]["functions"]
assert any(item["name"] == "cmsDoTransform" and item["count"] > 0 for item in functions)
print("Little CMS smoke test passed: driver links, LLVM 20 metadata loads, and library coverage was recorded.")
PY
