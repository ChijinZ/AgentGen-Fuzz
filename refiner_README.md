## Refiner: LLM-guided fuzz driver refinement

Refiner is a command-line tool that takes a C/C++ library plus its existing fuzz drivers and automatically generates, compiles, and fuzzes new drivers to increase coverage with LLMs.

### Usage

#### Build

1) In the project root, build the release binary:

```
cargo build --release
```

This produces `./target/release/refiner`.

#### Prerequisites and environment

Run the following commands (Docker paths shown):

```
export OPENAI_API_KEY="<your_openai_api_key>"
export OPENAI_MODEL_NAME="gpt-5-mini"
export RUST_BACKTRACE=1
export PATH="/root/llvm-17/release/INSTALL/bin:$PATH"
export INSTRUMENTATION_RUNTIME_LIB_PATH="/root/llm_solver/target/release/libinstrument_runtime.so"
```

These variables are used for:

- OPENAI_API_KEY / OPENAI_MODEL_NAME: authenticate and select the LLM used for driver generation.
- https_proxy / http_proxy: optional proxies to reach OpenAI from inside Docker.
- RUST_BACKTRACE: enable Rust backtraces for debugging on errors.
- PATH: ensure instrumented LLVM toolchain (clang/clang++) is used during builds. In the provided Docker image, the path is `/root/llvm-17/release/INSTALL/bin`.
- INSTRUMENTATION_RUNTIME_LIB_PATH: absolute path to the instrumentation runtime .so; the tool injects it as a linker arg. In the provided Docker image, the path is `/root/llm_solver/target/release/libinstrument_runtime.so`.

#### Prepare a target (example: lcms)

- If not prebuilt, build the target once (may take 5–10 minutes):

```
cd data/lcms
bash build.sh
```

After that, the built target will appear under `output/build`. In the provided Docker image, it has already been built, so you can skip this step.

#### Run

Keep the output directory to resume a run. Move it aside before starting a fresh run.

Run from the repo root:

```
./target/release/refiner lcms --refine-drivers-dir="./drivers_to_be_refined/lcms/" -c=122
```

- `lcms`: the target project name (must match an entry under `data/`).
- `--refine-drivers-dir`: directory containing existing drivers (each includes `LLVMFuzzerTestOneInput`).
- `-c, --cores`: number of CPU cores to utilize (e.g., `-c=122`). Tune per your machine.

Typical end-to-end runtime is about 6 hours. All artifacts are written under `output/lcms/`.
Key results: `misc/new_drivers_vec.json` (newly generated drivers and their bottlenecks) and
`misc/refiner_summary.json` (coverage before/after and timings).

#### What refiner produces

All per-target outputs are placed under `output/<target>/misc` and adjacent per-target directories. Key files:

- `misc/llm_record.txt`: prompts and responses used during refined driver generation.
- `misc/bottleneck_functions.json`: the prioritized queue of uncovered “bottleneck” functions.
- `misc/new_drivers_vec.json`: the set of newly generated drivers and their associated bottlenecks.
- `misc/refiner_summary.json`: timing and coverage summary of the run.
- `misc/observer_final.json`: final coverage observer snapshot.
- `seeds/succ/*` and `seeds/err/*`: saved drivers that compiled/executed successfully or failed, respectively.

The process is resumable: if monitor/state files exist, refiner loads them and skips already-completed phases.

### Technical details

#### Internal workflow (high-level)

1) Environment and config
   - Initializes OpenAI env (`OPENAI_*`), parses CLI (`target`, `--refine-drivers-dir`, `-c/--cores`, etc.), and sets up logging and global thread pool sized by `--cores`.
   - Performs an OpenAI connectivity sanity check; the run aborts early if it fails.

2) input driver collection and running them for dynamic-info collection
   - Loads all drivers from `--refine-drivers-dir`.
     - If a file matches the internal driver format, it is loaded directly.
     - Otherwise, an LLM prompt infers which API gadgets a driver invokes, and the driver is wrapped with those gadgets.
   - Each driver is compiled/executed to validate and collect baseline coverage. Valid drivers are saved and queued.
   - Drivers are run for a “normal” fuzzing window to accumulate corpus and the customized instrumented binaries of them are used to collect dynamic info (e.g., the covered branches, the covered functions, etc. see StaticInfoFromInstrumentation and DynamicInfoFromInstrumentation in src/dynamic_analysis_helper.rs for more details).
   - State snapshot is persisted (monitor, deopt, observer).

3) Bottleneck discovery
   - Identifies uncovered functions that are close to being reached (using branch-distance and usefulness thresholds) and prioritizes them (min-heap).
   - The algorithm is implemented in find_bottleneck_functions in src/dynamic_analysis_helper.rs.
   - Results are cached to `bottleneck_functions.json`.

4) Driver refinement loop
   - For each bottleneck function in priority order, the tool iteratively queries the LLM to produce a refined driver that should reach it. Context includes:
     - The most relevant existing driver
     - Call-site code for the target path
     - Uncovered branch conditions along that path
     - The API on which the path nearly reaches the target
     - Error feedback and prior “thoughts” from previous attempts
   - Each generated driver is compiled and quickly fuzzed. If it increases coverage, it’s accepted and the loop breaks for that bottleneck; otherwise, the loop iterates with feedback (up to a max iteration count).
   - All prompts/responses are appended to `llm_record.txt`.

5) Run refined drivers and update coverage
   - Newly accepted drivers are run for a “new driver” fuzzing window to accumulate coverage; the observer and queues are updated accordingly.
   - Bottlenecks are recomputed for reporting.

6) Summarize
   - Writes `refiner_summary.json` with per-phase timings, before/after coverage, and bottleneck coverage statistics; writes `observer_final.json`.

#### Runtime configuration

Refiner reads these environment variables at startup. Timeouts are in seconds.
Use `-c` to set the number of Rayon threads.

| Variable | Default |
| --- | ---: |
| AGENTGEN_NORMAL_FUZZ_TIMEOUT_SECS | 7200 |
| AGENTGEN_NEW_DRIVER_FUZZ_TIMEOUT_SECS | 21600 |
| AGENTGEN_MAX_REFINE_ITERATION | 10 |
| AGENTGEN_USEFUL_BOTTLENECK_THRESHOLD | 40 |
| AGENTGEN_MAX_NEW_DRIVER_FOR_UNCOVERED_APIS | 30 |

## Checkpoints, snapshots and reporting

Refiner publishes `misc/refiner_checkpoint.json` atomically after each committed
stage. The manifest records a run ID, stage, next seed ID, input/configuration
fingerprints and checksummed artifacts in immutable `misc/checkpoints/`
generations. Resume validates the whole generation and scans existing output
files and work directories before allocating IDs, including files left by an
interrupted, uncommitted stage. Configuration/input mismatches and incomplete or
corrupt generations are errors. Only one writer can own the output directory.

Version 2 stores stage measurements, timings, check history, the task journal,
and cached input data. Program sources and profiles share content-addressed
copies. Keep the entire `misc/checkpoints/` directory. Restart with the same
inputs, settings, and model to restore the working copies and skip committed
stages. Once the final stage is committed, restarting restores the original
summary without contacting the provider. Analysis readers still accept older
snapshots. Version 1 and manifest-free runs lack stage history and require a
fresh output directory for a new run.

Instrumentation uses an owned `/dev/shm/my_instrumentation_<project>_<pid>_*`
directory and passes each file through `MY_DYNAMIC_INFO_FILE`. Loading a snapshot
does not take ownership of its stored shm path. Cleanup removes only the owning
monitor's temporary directory.

New `observer_final.json` files contain JSON; `.yaml` files contain YAML. Readers
also accept legacy YAML stored under a `.json` name, `misc/observer`,
`misc/observer.yaml`, and `adgs/observer.yaml`. Invalid and empty files are
reported separately from missing snapshots. AgentGen queries prefer a validated
checkpoint so Monitor and Observer describe the same committed stage.

`refiner_summary.json` schema 2 retains the existing coverage keys. Missing or
failed library metrics are `null`, while measured zero remains `0`.
`coverage_snapshots` records the status, reason, source, and counts for each
stage. Coverage is cumulative over historical seeds, successful drivers, and
current profiles; `coverage_baseline` identifies fresh and resumed baselines.
Each task is recorded as `Pending` before dispatch. Recovery marks unfinished submissions as `Cancelled` and counts retries separately. Terminal states are `Produced`, `NoResult`, `Failed`, and `Cancelled`.
Failed or cancelled tasks and missing or failed metrics produce `run_status: "partial"`.
`refiner_tasks.json` retains task outcomes across resume attempts for the same
run ID. Driver history retains all events in `records`, while `terminal_checks`
and `statistics` count each program once. Check history spans committed stages. When a run fails, Refiner attempts to write the error and a failed status to the summary.

`--query-budget` applies to the fuzzer entry point; Refiner uses the existing
`AGENTGEN_*` stage, iteration and timeout limits and does not impose a provider
spending cap. See `llvm-plugin/README.md` for the executor's compiler selection.

The offline regression suite uses temporary directories and fixtures.

~~~sh
cargo test --locked --offline --test refiner
~~~
