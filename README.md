# AgentGen

AgentGen helps test C and C++ libraries. It uses a language model to revise fuzz
drivers, which are small programs that feed test inputs to a library. AgentGen
uses coverage information to identify code that existing drivers have missed.

This repository contains the implementation used in the TOSEM paper
*AgentGen: Agentic Fuzz Driver Generation with Path-Aware Analysis to Explore
Previously Untested Code*. It includes the source code and build instructions.
The paper's test inputs, generated drivers, coverage files, and results are
outside this repository.

## Build on Linux

Install Rust and Cargo, a C compiler, `pkg-config`, and the development headers
for OpenSSL, Fontconfig, and FreeType. The build was tested with Rust 1.88.
Cargo may download dependencies on the first build.

```sh
bash scripts/tosem/build.sh
bash scripts/tosem/check.sh
```

The build puts the command-line programs in `target/release/`. Add `--debug`
to the build command to put them in `target/debug/`. The check command verifies
that the Rust code compiles and runs three unit tests for how AgentGen records
driver checks. Both commands run without an API key or a library to test.

Refiner is the command-line program that revises existing drivers. Its
[English guide](refiner_README.md) and [Chinese guide](refiner_README_zh.md)
explain what you need to run it and how to view its options.

## Where to find the code

| Path | Contents |
| --- | --- |
| `src/bin/refiner.rs` | Refiner command-line program |
| `src/dynamic_analysis_helper.rs` | Reads compiler output and records which code ran |
| `data/` | Configuration and build scripts for supported libraries |
| `testsuites/` | Small C and C++ programs used by tests |

## Analyze your own results

- `python3 scripts/count_llm_query.py LOG` counts model requests recorded in a log file.
- `python3 scripts/analyze_llm_times.py --help` lists options for summarizing request times.
- `python3 scripts/compare_with_oss-fuzz.py --input-dir DIR --output-dir DIR`
  compares coverage reports you provide with public OSS-Fuzz metrics. Install
  the Python packages in `scripts/requirements.txt` to run this comparison.
