# AgentGen LLVM pass plugin

AgentGen builds as an out-of-tree New Pass Manager plugin for LLVM 17 and 20.
Build one plugin per LLVM installation. Both versions use the same
[AgentGen runtime](../runtime/Cargo.toml).

![Dual Compilation & Instrumentation Pipeline](../docs/assets/compilation_pipeline.png)

## Build

```sh
export MY_LLVM_BIN=/path/to/llvm/bin
export PATH="$MY_LLVM_BIN:$PATH"
build_dir="llvm-plugin/build-$("$MY_LLVM_BIN/llvm-config" --version)"
cmake -S llvm-plugin -B "$build_dir" \
  -DCMAKE_BUILD_TYPE=Release \
  -DLLVM_DIR="$("$MY_LLVM_BIN/llvm-config" --cmakedir)" \
  -DCMAKE_CXX_COMPILER="$MY_LLVM_BIN/clang++"
cmake --build "$build_dir" --parallel
```

The output is `$build_dir/libAgentGenInstrumentation.so`. From the repository
root, build the CLI tools and runtime together:

```sh
cargo build --locked --release --lib --bin refiner --bin agentgen_tool
```

The runtime is written alongside the tools as `target/release/libinstrument_runtime.so`.

## Compile with instrumentation

```sh
export AGENTGEN_INSTRUMENTATION_MODE=lto_plugin
export AGENTGEN_LLVM_PLUGIN_PATH="$PWD/$build_dir/libAgentGenInstrumentation.so"
export AGENTGEN_REAL_CLANG="$MY_LLVM_BIN/clang"
export AGENTGEN_REAL_CLANGXX="$MY_LLVM_BIN/clang++"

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
- `legacy_builtin`: use the installed customized LLVM 17 pass. This is the fallback
  when no standalone plugin is found and preserves `ENABLE_MY_INSTRUMENTATION`.
- `explicit_opt`: emit linked bitcode, run `opt` with the explicit
  `agentgen-instrumentation,verify` pipeline, then link the executable. Intended
  for protocol/IR diagnostics with the matching compiler and `opt`.

Set `AGENTGEN_LLVM_PLUGIN_PATH` to select a plugin; the historical wrapper
variable `AGENTGEN_PASS_PLUGIN` remains supported. `clang`/`clang++` and LLD
continue to come from `PATH`, along with `llvm-profdata` and `llvm-cov`. Keep
those tools on the same LLVM installation.

The CLI tools find `libinstrument_runtime.so` beside the executable. The
checkout's compiler wrappers and target build scripts look in `target/release`
and `target/debug`, using `CARGO_TARGET_DIR` when set. Set
`INSTRUMENTATION_RUNTIME_LIB_PATH` to override the location.
The standalone modes override the legacy pass switch to `false`, enable only
`AGENTGEN_PLUGIN_ENABLE=1`, and reject missing/stale metadata after linking.
The plugin also recognizes already-instrumented modules and skips a second pass.

Both collection paths set `MY_OUTPUT_FILE_NAME` to the binary path. New metadata
contains schema version 1, runtime ABI 1, pass/LLVM versions, a per-link build ID,
and actual capabilities. Use a runtime with the switch-arm and operand-summary
extensions to exercise the full [instrumentation protocol](PROTOCOL.md).
Legacy JSON remains readable with unknown version fields.
Calibration rejects incompatible declared protocols;
use `legacy_builtin` for a legacy run or rebuild its baselines for the new pass.
When moving from LLVM 17 to 20 or back, rebuild the target and its baselines
with the selected LLVM and start a new Refiner output directory. Calibration
keeps the LLVM version check when combining artifacts.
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

With a compatible runtime library already built, run the same check for each
LLVM installation. It builds the plugin in a temporary directory, runs the
protocol tests, then verifies Rust executor linking, decoding and LLVM coverage.
The Clang installation needs the compiler-rt fuzzer and profile libraries.

```sh
bash llvm-plugin/tests/check-toolchain.sh /path/to/llvm-17/bin "$PWD/target/release/libinstrument_runtime.so"
bash llvm-plugin/tests/check-toolchain.sh /path/to/llvm-20/bin "$PWD/target/release/libinstrument_runtime.so"
```

To run only the Python protocol tests against an existing build:

```sh
python3 llvm-plugin/tests/protocol.py \
  --llvm-bin "$MY_LLVM_BIN" \
  --plugin /absolute/path/to/libAgentGenInstrumentation.so \
  --runtime /absolute/path/to/libinstrument_runtime.so
```

This uses the explicit `opt -passes=agentgen-instrumentation,verify -verify-each`
pipeline to test entry call edges, one-based API slots, function IDs and both
branch directions. The C++ exception fixture also verifies invoke instrumentation,
shared normal destinations with PHIs, shared landingpads (including unrelated
throwing calls), and API context cleanup after both returns and exceptions.
The regression also links through Full LTO, checks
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

## Local analysis and callsites (pass 1.2)

The schema and runtime ABI remain version 1. New JSON fields are additive:

- `Jumps[].operand_origins` gives bounded local provenance (`Argument`,
  `ArgumentField`, `LocalValue`, `GlobalConstant`, `CallResult`, `Merged`, or
  `Unknown`). Traversal has a path visited set, depth limit 24, and 256-value
  budget. Constant GEP offsets use `DataLayout`; field names require compatible
  DWARF member offsets. Alias analysis and interprocedural taint are outside this
  analysis. Confidence and uncertainty accompany incomplete hints.
- `IndirectCalls` contains graded constant-table and callback-assignment
  candidates, including bounded forwarding of known callback arguments into
  constructor field stores. Candidate edges never enter the legacy direct `CallGraph` or
  become coverage observations. Unknown candidate completeness remains explicit.
- `CallSites` preserves original blocks, source locations and postdominator-based
  control dependencies, including exception edges and reconverging branches.
  `control_kind` distinguishes conditional jumps from invoke/other CFG edges. References
  to instrumented branches use jump/arm IDs; driver-only conditions retain their
  original control block IDs. Module-local site IDs retain build provenance
  when Rust merges artifacts.
- Jump and arm structural fingerprints exclude SSA names and source traversal
  order. Rust first honors known build-local identities, then uses source
  location and fingerprints/predicate/operand/successor facts. Ambiguous legacy
  duplicates remain independent and carry a calibration reason.

MCP coverage evidence and bundled OpenCode contexts expose provenance hints.
`query_call_context` keeps direct sites, static indirect candidates and dynamically
observed API execution relations separate. Existing runtime observations cannot
confirm the target of a particular indirect callsite; that status stays unknown.

## Refiner ledgers and budget policy

`refiner_summary.json` and persisted progress add independent `API`, `Inter`,
and `Intra` ledgers, task lifecycle histories, and per-round budget decisions.
Coverage contributions are deduplicated sets relative to a shared wave baseline;
contributions shared across stages are reported explicitly. Source-line identities
require LLVM coverage segments. ROI uses summed task wall time plus collection
wall time; verification and measurement times are also reported separately.
Legacy artifacts have no invented provenance or task measurements.

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `AGENTGEN_BUDGET_POLICY` | `fixed` | `fixed` preserves existing allocation; `roi_adaptive` reserves evaluation floors and gives spare tasks to higher measured branches/min. |
| `AGENTGEN_MIN_STAGE_TASKS` | `1` | Minimum evaluations per available stage, with priority for stages below their run-wide floor. |
| `AGENTGEN_ROUND_TASK_BUDGET` | unlimited (`fixed`), `30` (`roi_adaptive`) | Maximum target evaluation tasks in a round. |
| `AGENTGEN_MAX_TOTAL_TASKS` | unlimited | Maximum target evaluation submissions across the run and resumes. API selection requests are orchestration, outside this target budget. |
| `AGENTGEN_REFINE_ROUNDS` | existing default | Existing upper bound on refinement rounds. |

Adaptive runs start with the API evaluation floor; subsequent rounds can allocate
additional tasks to any of the three stages. Unknown ROI uses deterministic
fallback allocation. Decisions and submitted counts survive checkpoints.
Discovered/selected/started/unmeasured/unknown/cancelled targets remain retriable;
only confirmed covered or measured-miss targets enter discovery exclusions.
Existing CLI flags, providers and legacy summary fields remain available.
MCP instrumentation status and coverage summary expose ledgers and decisions.
