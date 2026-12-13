# AgentGen-Fuzz technical design

AgentGen-Fuzz starts with a C or C++ library and existing fuzz drivers. LLVM
instrumentation shows which library APIs those drivers exercise, which
branches they take, and where nearby code remains uncovered. Refiner uses
that evidence to propose new drivers and measures their coverage before
carrying them into the next round.

## Collecting evidence

The LLVM pass instruments the program at full LTO link time, when it can
inspect code across translation units. It writes a static description of
the call graph, source locations, branch conditions, switch arms, and
data origins. The runtime records calls and branch outcomes in a file
shared with the analysis process. Keeping these records by driver, input,
and API lets Refiner associate an uncovered path with a driver that
already reaches part of it. [LLVM instrumentation protocol](../llvm-plugin/PROTOCOL.md)

LLVM assigns function and branch IDs for each linked binary. Refiner
matches records across drivers using source locations and structural
context, with caller context to distinguish inlined copies. It checks
metadata compatibility before merging results and keeps individual input
observations available for path matching. This prevents branch outcomes
from different executions from forming an apparent path that no single
input took.

## Choosing what to cover

Refiner considers three kinds of targets:

- **Uncovered APIs.** A driver can call an exported API that the existing
  drivers leave untested.
- **Unreached functions.** A recorded call path may lead toward an
  unreached function behind a small number of uncovered branch outcomes.
- **Untaken branches within reached functions.** A function can already
  have coverage while one side of a conditional or an individual switch
  arm remains untested.

Refiner ranks branch targets using reachability from the driver entry,
the remaining branch outcomes along the path, and the estimated coverage
gain. Where LLVM metadata is available, it estimates gain from lines
controlled by the selected edge and subtracts lines already covered.
Estimates guide ranking. The coverage report uses measurements from the
resulting drivers.

## Generating and checking drivers

A generation request includes the most relevant existing driver, the
target API, the call and branch context, and source excerpts. When using
OpenCode, the agent can inspect the source and query the same evidence
through `agentgen_tool`. Its compile-only check gives feedback on syntax,
types, and linking before Refiner runs the candidate. The OpenAI and DMX
backends use the same coverage analysis and validation pipeline.
[OpenCode integration](opencode-integration.md)

Refiner compiles and tests each candidate, then records both any new
library coverage and whether the requested function or branch was reached.
A driver can increase coverage elsewhere and still miss the target. Refiner
can keep that gain and use the measured miss to inform a targeted retry.
Later rounds start from the updated coverage and choose fresh targets.
The optional adaptive budget uses measured branch gains per unit of time
to allocate work across the three target categories.

## Reporting and resuming

Refiner records each stage under `output/<target>/misc/`.

| File | Contents |
| --- | --- |
| `bottleneck_functions.json` | Ranked branch targets and the evidence used to choose them |
| `new_drivers_vec.json` | Generated drivers and their target results |
| `refiner_summary.json` | Coverage changes, round and task outcomes, and timings |
| `observer_final.json` | Final coverage state used by analysis queries |
| `refiner_checkpoint.json` and `checkpoints/` | The latest committed stage and its immutable snapshot |

A checkpoint binds the inputs, configuration, stage, and checked output
files. One writer owns an output directory. Restarting with the same
inputs, settings, and model restores the last committed stage and keeps
driver IDs unique across interrupted attempts.

Coverage measurements accumulate across completed stages. The summary
stores a measured zero as `0` and unavailable measurements as `null`, with
a status and reason for each stage. This distinction also matters when
interpreting a driver that appears to miss its target.
