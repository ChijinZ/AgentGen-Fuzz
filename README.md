# AgentGen-Fuzz

[![MIT license](https://img.shields.io/badge/license-MIT-2ea44f)](LICENSE)
[![LLVM 17 and 20](https://img.shields.io/badge/LLVM-17%20%7C%2020-6f42c1)](llvm-plugin/README.md)
[![Docker LLVM 20](https://img.shields.io/badge/Docker-LLVM%2020-2496ed?logo=docker&logoColor=white)](#build-with-docker)

**AgentGen-Fuzz** takes a C or C++ library and a set of existing fuzz drivers. Its path-aware analysis combines whole-program LLVM analysis with runtime coverage to identify code that the existing drivers miss. It then generates and tests new drivers aimed at reaching that code.

The `main` branch contains the latest version of AgentGen-Fuzz. The code accompanying our TOSEM paper is available on the [tosem-source branch](https://github.com/ChijinZ/AgentGen-Fuzz/tree/tosem-source).

## Architecture

![AgentGen-Fuzz Architecture](docs/assets/overview.png)

AgentGen-Fuzz operates in two tightly coupled stages:

1. **Stage 1 — Compilation & Path-Aware Profiling**: An out-of-tree LLVM pass plugin (`llvm-plugin`) instruments target libraries at Full LTO link time and emits versioned static metadata (call graph, branch/switch predicates, exclusive per-arm downstream gain, parameter/struct-field origins, and indirect-call candidates). Running existing fuzz drivers collects dynamic coverage, hit frequencies, input provenance, and optional runtime operand summaries into shared memory.
2. **Stage 2 — Agentic Driver Generation & Refinement**: `refiner` ranks high-value uncovered frontiers (inter-procedural bottlenecks, intra-procedural 1-flip branches, and `switch` arms) and drives an **OpenCode** agent equipped with read-only source access and the local **`agentgen_tool` MCP server** (or falls back to pure-LLM `openai`/`dmx` backends). Candidate drivers are verified, compiled, fuzzed, and fed back into subsequent refinement rounds.

## Key Capabilities

- **Standalone LLVM 17 / 20 Pass Plugin (`lto_plugin`)**: Out-of-tree New Pass Manager plugin loaded via LLD (`-flto=full -fuse-ld=lld --load-pass-plugin`) with anti-double-instrumentation and versioned metadata validation.
- **Rich Path-Aware Context**: Tracks boolean branches and full `switch` arms, exclusive `BasicBlockEdge`-dominated downstream gain, structured IR predicates, callsite control dependencies, bounded parameter/struct-field origins, and layered indirect-call resolution.
- **OpenCode × MCP Integration**: Runs OpenCode under a least-privilege sandbox (`read`/`grep`/`glob`/`list` + `agentgen_*` MCP tools) with session continuity and fast `compile_only` pre-flight checks.
- **Multi-Round Frontier Expansion & ROI Budgeting**: Iteratively expands coverage over `AGENTGEN_REFINE_ROUNDS` using updated dynamic snapshots, with independent API / inter-procedural / intra-procedural ROI ledgers and `AGENTGEN_BUDGET_POLICY` (`fixed` | `roi_adaptive`).
- **Pluggable Providers**: Switch between `PROVIDER=opencode` and pure-LLM baselines (`PROVIDER=openai`, `PROVIDER=dmx`) without changing target builds or analysis pipelines.

## Quick Start

### Build with Docker

With Docker and Buildx installed, run these commands from the repository root
to build the LLVM 20 image and run the bundled Little CMS example offline.

```sh
bash docker/build-image.sh
docker run --rm --network none agentgen-fuzz:llvm20
```

See the [Docker guide](docker/README.md) for image contents and tool commands.

### Build from source

Use a matching LLVM 17 or 20 installation with Clang and LLD for the native build.

#### 1. Build the LLVM pass plugin

```bash
export MY_LLVM_BIN=/path/to/llvm/bin
export PATH="$MY_LLVM_BIN:$PATH"

cmake -S llvm-plugin -B llvm-plugin/build \
  -DCMAKE_BUILD_TYPE=Release \
  -DLLVM_DIR="$("$MY_LLVM_BIN/llvm-config" --cmakedir)" \
  -DCMAKE_CXX_COMPILER="$MY_LLVM_BIN/clang++"
cmake --build llvm-plugin/build --parallel
```

For other LLVM installations or plugin locations, see the [LLVM plugin guide](llvm-plugin/README.md).

#### 2. Build the CLI tools and instrumentation runtime

```bash
cargo build --locked --release --lib --bin refiner --bin agentgen_tool
```

This builds the instrumentation runtime alongside the tools in `target/release/`. AgentGen-Fuzz finds it there automatically.

#### 3. Build a target library (e.g., `lcms`)

```bash
(cd data/lcms && bash build.sh)
```

#### 4. Run refinement

Put your existing LCMS drivers in `drivers_to_be_refined/lcms/` or pass their directory to `--refine-drivers-dir`.

**With OpenCode + MCP (recommended):**

```bash
export PROVIDER=opencode
export OPENCODE_MODEL="deepseek/deepseek-chat"   # optional; defaults to OpenCode config
export AGENTGEN_REFINE_ROUNDS=2                  # optional; default 1

./target/release/refiner lcms \
  --refine-drivers-dir="./drivers_to_be_refined/lcms/" \
  -c=16
```

**With pure LLM baselines (`openai` or `dmx`):**

```bash
export PROVIDER=openai
export OPENAI_API_KEY="<your-key>"
export OPENAI_MODEL_NAME="gpt-5-mini"

./target/release/refiner lcms --refine-drivers-dir="./drivers_to_be_refined/lcms/" -c=16
```

Outputs are written under `output/<target>/` (notably `misc/refiner_summary.json`, `misc/new_drivers_vec.json`, and `seeds/succ/`).

## Standalone CLI / MCP Inspection

```bash
# Inspect coverage summary and top bottleneck frontiers
./target/release/agentgen_tool coverage-summary --target lcms
./target/release/agentgen_tool identify-bottlenecks --target lcms --limit 10
./target/release/agentgen_tool find-nearest-path --target lcms --query "cmsDoTransform"

# Start the stdio MCP server for OpenCode or any MCP client
./target/release/agentgen_tool mcp --target lcms --allow-verify
```

## Repository Layout

```text
src/
├── refiner/        # Multi-round refinement pipeline, bottleneck ranking, ROI ledger
├── agentgen/       # Path-aware analysis queries, MCP server, OpenCode bridge, verifier
├── request/        # Provider backends (opencode, openai, dmx)
├── execution/      # Compilation, fuzzing, LLVM coverage, instrumentation calibration
└── bin/            # Binaries: refiner, agentgen_tool
llvm-plugin/        # Standalone LLVM 17/20 pass plugin & protocol tests
runtime/            # Shared-memory instrumentation runtime
docker/             # LLVM 20 container build and Little CMS example
data/               # Target library build scripts and configurations
docs/               # Architecture assets and deep-dive guides
```

## Documentation

| Document | Description |
| --- | --- |
| [docker/README.md](docker/README.md) | LLVM 20 Docker image and offline smoke test |
| [docs/opencode-integration.md](docs/opencode-integration.md) | OpenCode × MCP architecture, sandbox permissions, CLI/MCP tools, and refinement options |
| [Technical design](docs/technique_details.md) | How AgentGen-Fuzz measures coverage, selects targets, and checks new drivers |
| [llvm-plugin/README.md](llvm-plugin/README.md) | Building and using the standalone LLVM 17/20 pass plugin and `Compile::CUSTOM` modes |
| [llvm-plugin/PROTOCOL.md](llvm-plugin/PROTOCOL.md) | Versioned static metadata schema, runtime ABI, switch-arm & operand-summary protocol |

## Testing

```bash
# Rust unit and integration tests
cargo test

# Standalone LLVM pass plugin protocol regression suite
bash llvm-plugin/tests/check-toolchain.sh "$MY_LLVM_BIN" "$PWD/target/release/libinstrument_runtime.so"
```

## Acknowledgments

AgentGen-Fuzz is built on top of [PromptFuzz](https://github.com/FuzzAnything/PromptFuzz).
We thank Yunlong Lyu, Yuxuan Xie, Peng Chen, and Hao Chen for developing PromptFuzz
and sharing its source code. Their paper is
[*Prompt Fuzzing for Fuzz Driver Generation*](https://doi.org/10.1145/3658644.3670396) (ACM CCS 2024).

## License

Original AgentGen-Fuzz contributions are available under the [MIT License](LICENSE).
Code from other projects remains subject to its own terms. See
[Third-party notices](THIRD_PARTY_NOTICES.md) for details.
