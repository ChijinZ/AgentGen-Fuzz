# Branch metadata and switch extension v1

The static schema and legacy runtime ABI remain version 1; pass version 1.1.0
adds capabilities `structured_branches`, `switch_arms_v1`, and
`edge_exclusive_lines`. Unversioned staticinfo, old monitors, the original
256 MiB runtime region, and the old two-argument switch callback remain readable.

Each jump retains its old fields and adds `condition_kind`, exact LLVM
`predicate`, `condition_bitwidth`, `operands`, and `arms`. Integer/float constants
are fixed-width hexadecimal bit patterns; their declared width is authoritative.
Every arm has an independent `arm_id`, typed `arm_kind`, raw direction, original
function-local target block ID, optional source location, and direct callees.
For boolean branches arm/direction 1 is true and 0 is false. For new switches
arm/direction 0 is default and positive IDs enumerate cases. New call-graph
switch constraints include `arm_id`; old constraints without it retain legacy
case-value semantics. `case_value` and `case_bitwidth` identify cases without
signedness loss, including case -1 and every 64-bit bit pattern.

`ir_confidence=ir_exact` identifies an IR edge, while `source_mapping` is
`source_unknown` unless independent source calibration establishes
`source_verified`. IR polarity alone does not verify source expression polarity.

All CFG metrics are captured before instrumentation. `edge_dominated_blocks`
uses `BasicBlockEdge` dominance; duplicate switch edges do not independently
own their shared successor. `reachable_blocks` is a separate reachability count.
`exclusive_source_lines` deduplicates locations in the function's own file,
excluding external inline locations. Rust applies `TargetSourceScope` and
subtracts file-level LLVM covered-line sets. Absent source measurements leave
`exclusive_uncovered_lines` unknown; ranking uses the static exclusive set as
an unmeasured estimate. Old metadata falls back to the original function estimate.

## Shared memory

Bytes `[0, 268435456)` are unchanged. New runtimes append 64 header bytes and
65536 records of 48 bytes (all integers little endian). Old readers can consume
the original prefix. An exact legacy-size file means switch measurement support
is unknown, not a measured miss. Unknown/truncated extensions are rejected.

| Header offset | Field |
| --- | --- |
| 0 | 8 bytes `AGSW0001` |
| 8 | u32 extension version = 1 |
| 12 | u32 record size = 48 |
| 16 | u32 capacity = 65536 |
| 20 | reserved u32 |
| 24 | u64 dropped events |
| 32 | reserved 32 bytes |

| Record offset | Field |
| --- | --- |
| 0 | u32 one-based API slot |
| 4 | u32 jump ID |
| 8 | u32 arm ID |
| 12 | u32 kind: 1 = exact arm; 2 = legacy operand |
| 16 | u32 condition bitwidth (0 for legacy callback) |
| 20 | reserved u32 |
| 24 | u64 operand bits (low 64 bits for wider conditions) |
| 32 | u64 saturating count; 0 denotes an unused slot |
| 40 | reserved u64 |

Records use open addressing and are updated under the runtime mutex; readers
consume files after process exit. A full table increments `dropped events`,
making absent-arm evidence incomplete while preserving recorded positive hits.
The new callback is
`__my_instr_switch_arm_v1(i64 jump, u32 arm, u32 width, u64 bits)`; the compiler
selects the arm by comparing at the original LLVM condition width.

`__my_instr_switch_operand(i64 jump, i64 bits)` records kind 2, independently of
the historical case/default count namespace. Rust normalizes those raw bits only
with a complete typed static case table of known width <= 64. Unknown widths and
ambiguous legacy default sentinels remain unknown. Thus neither sign extension
nor the legacy -1 sentinel can falsely establish a default hit.

The extension is shared between threads within a process. As with the legacy
bitmap, each measured process/input must use its own file. Concurrent processes
must not update the same file.

MCP `find_nearest_path` and `get_coverage_evidence` and their CLI equivalents
accept an optional `arm_id` / `--arm-id`, alongside all previous selectors.

## Batch 3: bounded operands and dirty-page index

New runtimes append `AGEX0001` after the complete `AGSW0001` region, at
`268435456 + 64 + 65536*48`. The legacy bitmap and switch region are unchanged.
The new region has a 64-byte little-endian header, an 8192-byte dirty-page
bitset, and 4096 fixed 368-byte operand records. Memory usage does not grow with
the number of executions or distinct operand values. Each hash lookup probes at
most 32 slots; overflow increments a dropped-event counter.

Header u32 fields at offsets 8, 12, 16, 20, 24, 28 are version=1, page size=4096,
index bytes=8192, capacity=4096, record size=368, flags. Flag bit 0 means the
bitmap page index is complete; bit 1 means operand summaries were enabled.
The u64 at offset 40 counts operand events dropped due to table/probe overflow.
Each bit identifies a dirty 4 KiB page in the original 256 MiB bitmap. The
runtime marks pages while holding the counter mutex, before writing counters.
When upgrading an existing legacy file, bit 0 remains clear: old counters may
exist on unindexed pages. Rust then uses the full streaming fallback. Both
legacy-only and switch-v1-only files remain readable, including old monitors
with no frequency or operand fields. Invalid/truncated extensions are errors.

Operand summaries are opt-in via `MY_OPERAND_SUMMARIES=1` in the measurement
process environment. The disabled path checks an atomic flag without acquiring
an extra mutex. Keys are (API slot, jump, operand side), with two sides per jump.
Each integer side stores at most 16 distinct raw values and their counts; it
also stores OR/AND masks, unsigned extrema and dropped-value counts. Pointer
sides store only null/non-null counts. Float sides store only finite/NaN/Inf
counts. Neither pointer addresses nor float payload bits are stored.

Record offsets: API/jump/side/kind are u32 at 0/4/8/12; kind 1=integer,
2=pointer, 3=float, 4=switch operand distribution. Kind 4 uses the integer
layout with the switch condition width. Pointer counters are u64 at 16/24; float counters at 32/40/48.
Integers use 56/64 for OR/AND, 72/80 for raw min/max, 88 for dropped values,
and 16 `(bits:u64,count:u64)` pairs at 96..352. Original integer width is u32
at 352, and total observations is u64 at 360 (committed last). Width-aware
integer signed extrema are i64 at 16/24; those offsets are type-specific.

The ICmp callback signature is unchanged. The low 32 bits of each type argument
are fixed ABI 1 tags (integer 13, pointer 15, unsupported 0). The integer and
pointer tags preserve the values used by legacy LLVM 17 artifacts. The pass
assigns tags by type, so changes to LLVM's enum numbering cannot change the
runtime protocol. The high 32 bits carry integer width. Old callbacks with
width 0 are still accepted. Rust interprets ranges using static operand width and predicate or
explicit signedness; equality alone does not imply signedness. Legacy signed
extrema that cannot be reconstructed from a truncated value set stay unknown.
Boolean-combination callbacks with predicate=-1 never produce ICmp summaries.

Dynamic analysis stores raw frequencies separately from binary trace sets.
Per-branch/function input and driver identity sets are persisted separately for
exact distinct counts across resume; compact MCP summaries contain counts and
a representative `fnv1a64-<16 hex digits>` input content digest. A saturated
u8 counter marks frequency as a lower bound. Legacy binary monitor traces are
never presented as recovered raw hit frequencies. MCP exposes the summaries in
coverage evidence and nearest-path/bundled context. Read-only target snapshots
are cached by checkpoint, monitor, observer and committed-artifact mtime/size;
a failed or concurrent reload cannot return the stale cached value.

Switch-v1 exact-arm records contain only the last operand bits for each arm;
those bits are never mislabeled as the distribution of default operands. With
operand summaries enabled, kind 4 records observe the actual bounded switch
value distribution independently of arm counters. Without that extension, only
legacy kind-2 value-keyed records provide raw distributions. Dropped-value
counts accompany bounded distributions in MCP/bundled context.
