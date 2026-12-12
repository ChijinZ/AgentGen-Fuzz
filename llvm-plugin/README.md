# AgentGen LLVM pass plugin

This builds AgentGen's existing LLVM instrumentation as an out-of-tree New Pass Manager plugin. The supported initial toolchain is LLVM 17.0.6, matching the version used by the project.

## Build

```sh
cmake -S llvm-plugin -B build/llvm-plugin \
  -DLLVM_DIR=/path/to/llvm-17/lib/cmake/llvm \
  -DCMAKE_CXX_COMPILER=/path/to/llvm-17/bin/clang++
cmake --build build/llvm-plugin --config Release
```

The output is `build/llvm-plugin/libAgentGenInstrumentation.so`.

## Compile with instrumentation

```sh
export AGENTGEN_PASS_PLUGIN="$PWD/build/llvm-plugin/libAgentGenInstrumentation.so"
export AGENTGEN_REAL_CLANG=/path/to/llvm-17/bin/clang
export AGENTGEN_REAL_CLANGXX=/path/to/llvm-17/bin/clang++
export INSTRUMENTATION_RUNTIME_LIB_PATH=/path/to/libinstrument_runtime.so

tools/agentgen-clang++ -g driver.cc -o ./out/fuzzer
```

Use `tools/agentgen-clang` for C inputs and `tools/agentgen-clang++` for C++ inputs. The wrappers enable Full LTO, load the pass into LLD, set the instrumentation environment variables, preserve the requested output path for `.staticinfo.json`, and link the runtime library. They forward all user arguments to Clang.

For projects with custom build scripts, point `CC` and `CXX` to these wrappers. If the build invokes a linker directly, it must use LLD and include `--load-pass-plugin` for the plugin. Full LTO is required so the pass can inspect linked module IR.

The plugin uses LLVM's C++ API and must be built against the same LLVM version as the Clang/LLD pair used to compile the target. ThinLTO is not supported by this integration currently.

## Refiner executor toolchain

The Rust `Executor` used by `refiner` and `naive_prompt_exp` invokes `clang++`
from `PATH` directly. It does not automatically select `tools/agentgen-clang++`
or consume `AGENTGEN_PASS_PLUGIN`. Its `CUSTOM` compilation mode expects the
instrumentation toolchain configured by the project build scripts. To use the
standalone wrapper with this executor, configure the compiler invocation in that
environment explicitly and verify the resulting `.staticinfo.json` and runtime
output. Building the plugin alone does not verify an end-to-end Refiner run.
