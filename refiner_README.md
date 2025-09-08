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
export https_proxy=TODO
export http_proxy=TODO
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

To reset from a previous run, remove the target's output directory:

```
rm -r output/lcms/
```

Run from the repo root:

```
./target/release/refiner lcms --refine-drivers-dir="./drivers_to_be_refined/lcms/" -c=122
```

- `lcms`: the target project name (must match an entry under `data/`).
- `--refine-drivers-dir`: directory containing existing drivers (each includes `LLVMFuzzerTestOneInput`).
- `-c, --cores`: number of CPU cores to utilize (e.g., `-c=122`). Tune per your machine.

Typical end-to-end runtime is about 6 hours. All artifacts are written under `output/lcms/`.
Key results: `misc/new_driver_vec.json` (newly generated drivers and their bottlenecks) and
`misc/refiner_summary.json` (coverage before/after and timings).

#### What refiner produces

All per-target outputs are placed under `output/<target>/misc` and adjacent per-target directories. Key files:

- `misc/llm_record.txt`: prompts and responses used during refined driver generation.
- `misc/bottleneck_functions.json`: the prioritized queue of uncovered “bottleneck” functions.
- `misc/new_driver_vec.json`: the set of newly generated drivers and their associated bottlenecks.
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

#### Tuning knobs and controls

Most time/iteration limits are compile-time constants defined in `src/dynamic_analysis_helper.rs`. Modify and rebuild to change them:

- `NORMAL_FUZZ_TIME_OUT` (default: 2h)
  - Duration of the initial fuzz run per usable driver during dynamic info collection.

- `NEW_DRIVER_FUZZ_TIME_OUT` (default: 2h)
  - Duration for running newly generated refined drivers to consolidate their coverage.

- `MAX_REFINE_ITERATION` (default: 10)
  - Maximum LLM refinement iterations per bottleneck function.

- `BRANCH_DISTANCE_THRESHOLD` (default: 3)
  - How close a function must be (in uncovered jumps) to be considered reachable.

- `USEFUL_BOTTLENECK_THRESHOLD` (default: 40)
  - Minimum number of unique bottleneck functions considered worthwhile to pursue.

#### Runtime options

- `-c, --cores` (CLI)
  - Sets the global Rayon thread pool size used across phases.

- `OPENAI_*` env vars
  - `OPENAI_API_KEY` and `OPENAI_MODEL_NAME` are required; others are optional.

- Proxies
  - Use `https_proxy`/`http_proxy` or `OPENAI_PROXY_BASE` if needed.

#### Notes

- Typical 6-hour runs can be shortened by reducing `NORMAL_FUZZ_TIME_OUT`, `NEW_DRIVER_FUZZ_TIME_OUT`, or `MAX_REFINE_ITERATION`, at the cost of lower coverage.
- Increasing `-c` speeds parallel work but increases system load.



