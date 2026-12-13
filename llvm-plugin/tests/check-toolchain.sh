#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <llvm-bin-dir> <runtime-so>" >&2
  exit 2
fi

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
llvm_bin=$(realpath -e -- "$1")
runtime=$(realpath -e -- "$2")
if [[ ! -f $runtime ]]; then
  echo "Expected a runtime shared library: $runtime" >&2
  exit 2
fi
for tool in clang clang++ ld.lld llvm-config llvm-cov llvm-dis llvm-profdata opt; do
  if [[ ! -x $llvm_bin/$tool ]]; then
    echo "Missing LLVM tool: $llvm_bin/$tool" >&2
    exit 2
  fi
done

build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
export PATH="$llvm_bin:$PATH"
export INSTRUMENTATION_RUNTIME_LIB_PATH="$runtime"
export AGENTGEN_TEST_LLVM_BIN="$llvm_bin"
export AGENTGEN_TEST_PASS_PLUGIN="$build_dir/libAgentGenInstrumentation.so"

cd "$repo_root"
cmake -S llvm-plugin -B "$build_dir" \
  -DCMAKE_BUILD_TYPE=Release \
  -DLLVM_DIR="$("$llvm_bin/llvm-config" --cmakedir)" \
  -DCMAKE_CXX_COMPILER="$llvm_bin/clang++"
cmake --build "$build_dir" --parallel
python3 llvm-plugin/tests/protocol.py \
  --llvm-bin "$llvm_bin" --plugin "$AGENTGEN_TEST_PASS_PLUGIN" --runtime "$runtime"

cargo test --locked --lib -- \
  execution::instrumentation::tests \
  branch_direction_calibration_end_to_end \
  batch2_switch_real_runtime_reader_end_to_end \
  batch3_runtime_operand_reader_roundtrip_with_api_resolution
