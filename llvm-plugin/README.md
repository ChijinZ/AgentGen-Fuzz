# AgentGen LLVM pass plugin

This builds AgentGen's existing LLVM instrumentation as an out-of-tree New Pass Manager plugin. The supported initial toolchain is LLVM 17.0.6, matching the version used by the project.

## Build

```sh
cmake -S llvm-plugin -B llvm-plugin/build \
  -DLLVM_DIR=/path/to/llvm-17/lib/cmake/llvm \
  -DCMAKE_CXX_COMPILER=/path/to/llvm-17/bin/clang++
cmake --build llvm-plugin/build --config Release
```

The output is `llvm-plugin/build/libAgentGenInstrumentation.so`.

## Compile with instrumentation

```sh
export AGENTGEN_LLVM_PLUGIN_PATH="$PWD/llvm-plugin/build/libAgentGenInstrumentation.so"
export AGENTGEN_REAL_CLANG=/path/to/llvm-17/bin/clang
export AGENTGEN_REAL_CLANGXX=/path/to/llvm-17/bin/clang++
export INSTRUMENTATION_RUNTIME_LIB_PATH=/path/to/libinstrument_runtime.so

tools/agentgen-clang++ -g driver.cc -o ./out/fuzzer
```

Use `tools/agentgen-clang` for C inputs and `tools/agentgen-clang++` for C++ inputs. The wrappers enable Full LTO, load the pass into LLD, set the instrumentation environment variables, preserve the requested output path for `.staticinfo.json`, and link the runtime library. They forward all user arguments to Clang.

For projects with custom build scripts, point `CC` and `CXX` to these wrappers. If the build invokes a linker directly, it must use LLD and include `--load-pass-plugin` for the plugin. Full LTO is required so the pass can inspect linked module IR.

The plugin uses LLVM's C++ API and must be built against the same LLVM version as the Clang/LLD pair used to compile the target. ThinLTO is not supported by this integration currently.

## Refiner executor toolchain

`Compile::CUSTOM` selects `AGENTGEN_INSTRUMENTATION_MODE` independently of
`openai`, `dmx`, or `opencode`:

- `lto_plugin`: Full LTO (`-flto=full`, `-fuse-ld=lld`) with LLD's
  `--load-pass-plugin=<absolute path>`. This is the default if the plugin exists
  at `llvm-plugin/build/libAgentGenInstrumentation.so` (also supports the former
  `build/llvm-plugin/` location), or a plugin path is configured.
- `legacy_builtin`: use the installed customized LLVM pass. This is the fallback
  when no standalone plugin is found and preserves `ENABLE_MY_INSTRUMENTATION`.
- `explicit_opt`: emit linked bitcode, run `opt` with the explicit
  `agentgen-instrumentation,verify` pipeline, then link the executable. Intended
  for protocol/IR diagnostics with the same LLVM-17 compiler and `opt`.

Set `AGENTGEN_LLVM_PLUGIN_PATH` to select a plugin; the historical wrapper
variable `AGENTGEN_PASS_PLUGIN` remains supported. `clang`/`clang++` and LLD
continue to come from `PATH`. Set `INSTRUMENTATION_RUNTIME_LIB_PATH` as before.
The standalone modes override the legacy pass switch to `false`, enable only
`AGENTGEN_PLUGIN_ENABLE=1`, and reject missing/stale metadata after linking.
The plugin also recognizes already-instrumented modules and skips a second pass.

Both collection paths set `MY_OUTPUT_FILE_NAME` to the binary path. New metadata
contains schema version 1, runtime ABI 1, pass/LLVM versions, a per-link build ID,
and actual capabilities. ABI 1 supports function/boolean-direction evidence in
API scopes; switch metadata is static only. Legacy JSON remains readable with
unknown version fields. Calibration rejects incompatible declared protocols;
use `legacy_builtin` for a legacy run or rebuild its baselines for the new pass.
Baseline files are processed in lexical path order and only compatible branch
tables/protocols are merged. Contributing build IDs are retained by the monitor.

The read-only tools `get_coverage_evidence` and `get_instrumentation_status` also
have `agentgen_tool get-coverage-evidence` / `get-instrumentation-status`
subcommands. `identify-bottlenecks` returns only targets currently uncovered in
the loaded dynamic snapshot; `--include-covered` includes historical covered
and unknown targets. MCP uses the equivalent `include_covered` boolean. Snapshot
IDs are derived from the loaded static/dynamic evidence. Legacy completeness
and unsupported observations are reported as unknown, not measured misses.

## Protocol regression test

After building the plugin and runtime, run:

```sh
python3 llvm-plugin/tests/protocol.py \
  --llvm-bin /path/to/llvm-17/bin \
  --plugin /absolute/path/to/libAgentGenInstrumentation.so \
  --runtime /absolute/path/to/libinstrument_runtime.so
```

This uses the explicit `opt -passes=agentgen-instrumentation,verify -verify-each`
pipeline to test entry call edges, one-based API slots, function IDs and both
branch directions. The C++ exception fixture also verifies invoke instrumentation,
shared normal destinations with PHIs, shared landingpads (including unrelated
throwing calls), and API context cleanup after both returns and exceptions.
The regression also links through Full LTO on the customized LLVM-17, checks
versioned metadata, verifies exactly one function callback/counter per event,
and exercises repeated-pass and legacy-bitcode guards.
The plugin uses private implementation symbols and a distinct pass class to
avoid binding to an older built-in pass in a customized LLVM installation.

For compatibility with older installed CallInst-only passes, Rust `CUSTOM`
compilations add `-fno-exceptions` when every source is readable and contains no
`try`, `catch`, or `throw` token. Explicit `-fexceptions` is respected. If an
included header requires exceptions, compilation retries with `-fexceptions`
and logs that the updated plugin is needed for complete API recording.

Bottleneck discovery uses `AGENTGEN_BRANCH_DISTANCE_THRESHOLD` (default `3`).
Only when raw discovery produces no candidates, it retries at `5` and then
`AGENTGEN_BRANCH_DISTANCE_FALLBACK_THRESHOLD` (default `6`). Set the fallback
threshold equal to the initial threshold to disable relaxation. Rejections log
the target, caller, reason and minimum positive remaining distance, independently
of the current threshold. Fully matched paths are excluded before selecting a
branch target, so a zero-distance path cannot hide an actionable sibling path.
Discovery still targets uncovered functions reached from covered callers;
uncovered branches inside an otherwise covered function do not themselves
become new function targets.
