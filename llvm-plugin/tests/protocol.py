"""Exercise the pass -> runtime ABI without rebuilding LLVM itself."""
import argparse
from collections import Counter
import json
import os
import re
from pathlib import Path
import subprocess
import struct
import tempfile
import unittest

parser = argparse.ArgumentParser()
parser.add_argument("--llvm-bin", type=Path, required=True)
parser.add_argument("--plugin", type=Path, required=True)
parser.add_argument("--runtime", type=Path, required=True)
args = parser.parse_args()


class InstrumentationProtocol(unittest.TestCase):
    def instrument(self, before, after, env):
        result = subprocess.run([args.llvm_bin / "opt", f"-load-pass-plugin={args.plugin}",
                                 "-passes=agentgen-instrumentation,verify", "-verify-each",
                                 before, "-o", after], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_origins_indirect_candidates_callsites_and_fingerprints(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "analysis.c"
            source.write_text(r"""
#include <stddef.h>
struct State { char tag; int level; int (*callback)(int); };
__attribute__((noinline)) int slow(int x) { return x + 2; }
__attribute__((noinline)) int fast(int x) { return x + 1; }
struct Config { int limit; int (*func)(int); };
static const struct Config configuration_table[] = { {1, slow}, {2, fast} };
__attribute__((noinline)) void assign(struct State *s) { s->callback = slow; }
__attribute__((noinline)) int alternate(int x) { return x + 3; }
__attribute__((noinline)) void assign_via_param(struct State *s, int (*fn)(int)) { s->callback = fn; }
__attribute__((noinline)) int dispatch(struct State *s, unsigned index) {
    if (s->level == 7) return fast(s->level);
    if (index < 2) return configuration_table[index].func(s->level);
    return s->callback(s->level);
}
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    struct State s = {0, size ? data[0] : 0, fast};
    assign(&s);
    assign_via_param(&s, alternate);
    return dispatch(&s, size);
}
""")
            raw, after = root / "raw.bc", root / "after.bc"
            env = dict(os.environ, ENABLE_MY_INSTRUMENTATION="false")
            subprocess.run([args.llvm_bin / "clang", "-O0", "-g", "-emit-llvm", "-c",
                            source, "-o", raw], env=env, check=True, capture_output=True)
            env.update(ENABLE_MY_INSTRUMENTATION="true", MY_OUTPUT_FILE_NAME=str(root / "analysis"))
            self.instrument(raw, after, env)
            static = json.loads((root / "analysis.staticinfo.json").read_text())
            functions = {f["name"]: f["func_index"] for f in static["Funcs"] if f}
            jumps = [j for j in static["Jumps"] if j.get("func_index") == functions["dispatch"]]
            field = next(o for j in jumps for o in j["operand_origins"] if o["kind"] == "ArgumentField")
            self.assertEqual((field["arg_index"], field["arg_name"], field["field_name"], field["offset"]),
                             (0, "s", "level", 4))
            for j in jumps:
                self.assertIn("block_id", j)
                self.assertRegex(j["jump_fingerprint"], r"^[0-9a-f]{32}$")
                self.assertTrue(all(re.fullmatch(r"[0-9a-f]{32}", a["arm_fingerprint"]) for a in j["arms"]))
            indirect = [i for i in static["IndirectCalls"] if i["caller_func_index"] == functions["dispatch"]]
            table = next(i for i in indirect if any(c["edge_kind"] == "ConstantTableCandidate" for c in i["candidates"]))
            self.assertEqual({c["function_name"] for c in table["candidates"]}, {"slow", "fast"})
            callback = next(i for i in indirect if any(c["edge_kind"] == "CallbackAssignmentCandidate" for c in i["candidates"]))
            self.assertTrue({"slow", "alternate"} <= {c["function_name"] for c in callback["candidates"]})
            self.assertTrue(all(i["has_unknown_candidates"] for i in indirect))
            sites = static["CallSites"]
            self.assertEqual(len({s["callsite_id"] for s in sites}), len(sites))
            call = next(s for s in sites if s["caller_func_index"] == functions["dispatch"] and s.get("callee_name") == "fast")
            self.assertEqual(call["edge_kind"], "Direct")
            self.assertEqual(call["callee_func_index"], functions["fast"])
            self.assertTrue(call["control_dependencies"])
            self.assertEqual(call["control_dependencies"][0]["arm_id"], 1)
            self.assertIn("source_location", call)
            for site in indirect:
                self.assertTrue(any(s.get("indirect_callsite_id") == site["callsite_id"] for s in sites))
            # Candidate edges must not pollute the legacy direct graph.
            self.assertNotIn(str(functions["slow"]), static["CallGraph"][str(functions["dispatch"])])

    def test_bounded_phi_origins_and_shared_callsite_control_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "cycles.c"
            source.write_text(r"""
__attribute__((noinline)) int leaf(int x) { return x + 1; }
__attribute__((noinline)) int cycle(unsigned count) {
    unsigned value = 0;
    while (value < count) value += (count & 1) + 1;
    return value;
}
__attribute__((noinline)) int shared(int x) {
    if (x == 7) leaf(x);
    return leaf(x + 1);
}
__attribute__((noinline)) int from_call(int x) { if (leaf(x) == 2) return 1; return 0; }
__attribute__((noinline)) int merge(int x, int y) { if (x + y == 7) return 1; return 0; }
__attribute__((noinline)) int sw1(int x) { switch(x) {case -1: return leaf(x); default: return 0;} }
__attribute__((noinline)) int sw2(int x) { switch(x) {case -2: return leaf(x); default: return 0;} }
""")
            raw, promoted, after = (root / name for name in ("raw.bc", "promoted.bc", "after.bc"))
            env = dict(os.environ, ENABLE_MY_INSTRUMENTATION="false")
            subprocess.run([args.llvm_bin / "clang", "-O0", "-g", "-Xclang", "-disable-O0-optnone",
                            "-emit-llvm", "-c", source, "-o", raw], env=env, check=True, capture_output=True)
            subprocess.run([args.llvm_bin / "opt", "-passes=mem2reg", raw, "-o", promoted],
                           env=env, check=True, capture_output=True)
            env.update(ENABLE_MY_INSTRUMENTATION="true", MY_OUTPUT_FILE_NAME=str(root / "cycles"))
            self.instrument(promoted, after, env)
            static = json.loads((root / "cycles.staticinfo.json").read_text())
            funcs = {f["name"]: f["func_index"] for f in static["Funcs"] if f}
            def origins(function):
                def walk(origin):
                    yield origin
                    for child in origin.get("origins", []):
                        yield from walk(child)
                return [o for j in static["Jumps"] if j.get("func_index") == funcs[function]
                        for origin in j["operand_origins"] for o in walk(origin)]
            self.assertTrue(any(o["kind"] == "Unknown" and "cyclic" in o.get("uncertainty_reason", "") for o in origins("cycle")))
            self.assertTrue(any(o["kind"] == "Argument" for o in origins("cycle")))
            self.assertTrue(any(o["kind"] == "CallResult" for o in origins("from_call")))
            self.assertTrue(any(o["kind"] == "Merged" for o in origins("merge")))
            calls = [c for c in static["CallSites"] if c["caller_func_index"] == funcs["shared"]]
            self.assertEqual(len(calls), 2)
            self.assertTrue(calls[0]["control_dependencies"])
            self.assertFalse(calls[1]["control_dependencies"])
            switches = [next(j for j in static["Jumps"] if j.get("func_index") == funcs[f] and j["type"] == "switch") for f in ("sw1", "sw2")]
            self.assertNotEqual(switches[0]["jump_fingerprint"], switches[1]["jump_fingerprint"])

    def test_lto_plugin_versioned_protocol_and_zero_duplicates_on_llvm17(self):
        version = subprocess.run([args.llvm_bin / "clang", "--version"],
                                 check=True, capture_output=True, text=True).stdout
        self.assertIn("version 17.", version)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / "fixture.c", root / "fixture"
            source.write_text(r"""
#include <stddef.h>
__attribute__((noinline)) int leaf(void) { return 1; }
__attribute__((noinline)) int api(unsigned char x) {
    if (x == 7) return leaf();
    return 0;
}
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    return size ? api(data[0]) : 0;
}
int main(void) {
    unsigned char input = 7;
    LLVMFuzzerTestOneInput(&input, 1);
    return 0;
}
""")
            # Poison the inherited legacy setting. The production wrapper must
            # override it while loading the standalone Full LTO plugin.
            env = dict(os.environ, ENABLE_MY_INSTRUMENTATION="true",
                       AGENTGEN_REAL_CLANG=str(args.llvm_bin / "clang"),
                       AGENTGEN_LLVM_PLUGIN_PATH=str(args.plugin.resolve()),
                       INSTRUMENTATION_RUNTIME_LIB_PATH=str(args.runtime.resolve()),
                       AGENTGEN_INSTRUMENTATION_BUILD_ID="protocol-lto-test")
            wrapper = Path(__file__).resolve().parents[2] / "tools" / "agentgen-clang"
            result = subprocess.run([wrapper, "-O0", "-g", source, "-o", binary],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            static = json.loads(Path(str(binary) + ".staticinfo.json").read_text())
            self.assertEqual(static["schema_version"], 1)
            self.assertEqual(static["runtime_abi_version"], 1)
            self.assertEqual(static["pass_version"], "1.2.0")
            self.assertTrue(static["llvm_version"].startswith("17."))
            self.assertEqual(static["build_id"], "protocol-lto-test")
            self.assertTrue({"invoke_apis", "ir_condition", "branch_directions"}
                            .issubset(static["capabilities"]))
            after = Path(str(binary) + ".after_instr.bc")
            ir = subprocess.run([args.llvm_bin / "llvm-dis", after, "-o", "-"],
                                check=True, capture_output=True, text=True).stdout
            functions = {f["name"]: f["func_index"] for f in static["Funcs"] if f}
            # The legacy pass omits this entry from metadata. Together with the
            # unique IDs and counters this proves which pass actually ran.
            self.assertIn("LLVMFuzzerTestOneInput", functions)
            for name in ("api", "leaf"):
                body = ir.split(f"@{name}(", 1)[1].split("\n}", 1)[0]
                entries = re.findall(r"call void @__my_instr_function_enter\(i64 (\d+)\)", body)
                self.assertEqual(entries, [str(functions[name])])
            shm = root / "bitmap"
            subprocess.run([binary], env=dict(env, MY_DYNAMIC_INFO_FILE=str(shm)),
                           check=True, capture_output=True)
            with shm.open("rb") as counters:
                for name in ("api", "leaf"):
                    counters.seek(128 * (1 << 19) * 2 + (1 << 20) + functions[name])
                    self.assertEqual(counters.read(1), b"\x01", name)
            # Loading the pass twice must not insert callbacks or overwrite the
            # existing metadata, even with the dedicated switch enabled.
            repeat = root / "repeat.bc"
            metadata = Path(str(binary) + ".staticinfo.json")
            original_metadata = metadata.read_bytes()
            self.instrument(after, repeat, dict(env, ENABLE_MY_INSTRUMENTATION="false",
                                               AGENTGEN_PLUGIN_ENABLE="1",
                                               MY_OUTPUT_FILE_NAME=str(binary)))
            repeated_ir = subprocess.run([args.llvm_bin / "llvm-dis", repeat, "-o", "-"],
                                         check=True, capture_output=True, text=True).stdout
            self.assertEqual(repeated_ir.count("call void @__my_instr_"),
                             ir.count("call void @__my_instr_"))
            self.assertEqual(metadata.read_bytes(), original_metadata)
            # Old builtin-instrumented bitcode has no module marker: the entry
            # callback guard must still prevent a second pass.
            legacy = root / "legacy"
            subprocess.run([args.llvm_bin / "clang", "-O0", "-g", "-flto", "-fuse-ld=lld",
                            source, args.runtime, "-o", legacy],
                           env=dict(env, ENABLE_MY_INSTRUMENTATION="true", AGENTGEN_PLUGIN_ENABLE="0",
                                    MY_OUTPUT_FILE_NAME=str(legacy)), check=True, capture_output=True)
            old_bc = Path(str(legacy) + ".after_instr.bc")
            old_ir = subprocess.run([args.llvm_bin / "llvm-dis", old_bc, "-o", "-"],
                                    check=True, capture_output=True, text=True).stdout
            guarded = root / "legacy-guarded.bc"
            self.instrument(old_bc, guarded, dict(env, ENABLE_MY_INSTRUMENTATION="false",
                                                  AGENTGEN_PLUGIN_ENABLE="1"))
            guarded_ir = subprocess.run([args.llvm_bin / "llvm-dis", guarded, "-o", "-"],
                                       check=True, capture_output=True, text=True).stdout
            self.assertEqual(guarded_ir.count("call void @__my_instr_"),
                             old_ir.count("call void @__my_instr_"))

    def read_switch_extension(self, path):
        with path.open("rb") as data:
            data.seek(1 << 28)
            header = data.read(64)
            self.assertEqual(header[:8], b"AGSW0001")
            version, record_size, capacity = struct.unpack_from("<III", header, 8)
            self.assertEqual((version, record_size, capacity), (1, 48, 65536))
            self.assertEqual(struct.unpack_from("<Q", header, 24)[0], 0)
            records = []
            for _ in range(capacity):
                record = struct.unpack("<IIIIIIQQQ", data.read(record_size))
                if record[7]:
                    records.append(record)
            return records

    def test_optional_operand_summaries_and_dirty_page_index(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / "operands.c", root / "operands"
            source.write_text(r"""
#include <stddef.h>
#include <stdint.h>
volatile int sink;
__attribute__((noinline)) int probe(int x, void *p, double f) {
    if (p) sink += 1;
    if (f < 1.5) sink += 2;
    if (x < 0) sink += 3;
    switch (x) { case 0: sink += 4; break; default: sink += 5; }
    return sink;
}
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    for (int x = -20; x < 20; x++)
        probe(x, x % 2 ? 0 : (void *)(uintptr_t)0x123456789abcdefULL,
              x % 3 == 0 ? __builtin_nan("") : x % 3 == 1 ? __builtin_inf() : 0.25);
    return 0;
}
int main(void) { return LLVMFuzzerTestOneInput(0, 0); }
""")
            env = dict(os.environ, AGENTGEN_REAL_CLANG=str(args.llvm_bin / "clang"),
                       AGENTGEN_LLVM_PLUGIN_PATH=str(args.plugin.resolve()),
                       INSTRUMENTATION_RUNTIME_LIB_PATH=str(args.runtime.resolve()))
            wrapper = Path(__file__).resolve().parents[2] / "tools" / "agentgen-clang"
            result = subprocess.run([wrapper, "-O0", "-g", source, "-o", binary],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            static = json.loads(Path(str(binary) + ".staticinfo.json").read_text())
            func = next(f["func_index"] for f in static["Funcs"] if f.get("name") == "probe")
            jumps = [j for j in static["Jumps"] if j.get("func_index") == func]
            trailer = (1 << 28) + 64 + 65536 * 48
            for enabled in (False, True):
                shm = root / str(enabled)
                result = subprocess.run([binary], env=dict(env, MY_DYNAMIC_INFO_FILE=str(shm),
                    MY_OPERAND_SUMMARIES="1" if enabled else "0"), capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                with shm.open("rb") as data:
                    data.seek(trailer)
                    header = data.read(64)
                    self.assertEqual(header[:8], b"AGEX0001")
                    version, page_size, index_size, capacity, record_size, flags = struct.unpack_from("<IIIIII", header, 8)
                    self.assertEqual((version, page_size, index_size, capacity, record_size), (1, 4096, 8192, 4096, 368))
                    self.assertEqual(flags, 3 if enabled else 1)
                    index = data.read(index_size)
                    self.assertGreater(sum(x.bit_count() for x in index), 0)
                    self.assertLess(sum(x.bit_count() for x in index), 20)
                    records = [data.read(record_size) for _ in range(capacity)]
                    active = [r for r in records if struct.unpack_from("<Q", r, 360)[0]]
                if not enabled:
                    self.assertFalse(active)
                    continue
                for jump in jumps:
                    records = [r for r in active if struct.unpack_from("<I", r, 4)[0] == jump["jump_id"]]
                    self.assertEqual(len(records), 1 if jump["condition_kind"] == "switch" else 2)
                    operand = next(r for r in records if struct.unpack_from("<I", r, 8)[0] == 0)
                    kind = struct.unpack_from("<I", operand, 12)[0]
                    if kind == 2:
                        self.assertEqual(struct.unpack_from("<QQ", operand, 16), (20, 20))
                        self.assertEqual(operand[56:352], bytes(296))
                        self.assertNotIn(struct.pack("<Q", 0x123456789abcdef), b"".join(records))
                    elif kind == 3:
                        finite, nan, inf = struct.unpack_from("<QQQ", operand, 32)
                        self.assertEqual(finite + nan + inf, 40)
                        self.assertTrue(finite and nan and inf)
                    elif kind in (1, 4):
                        self.assertEqual(struct.unpack_from("<qq", operand, 16), (-20, 19))
                        self.assertEqual(struct.unpack_from("<I", operand, 352)[0], 32)
                        self.assertEqual(struct.unpack_from("<Q", operand, 88)[0], 24)
                        self.assertEqual(sum(struct.unpack_from("<Q", operand, i + 8)[0] > 0
                                             for i in range(96, 352, 16)), 16)
                    else:
                        self.fail(f"unexpected summary kind {kind}")

    def test_structured_predicates_switch_arms_and_exclusive_gain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fixture.c"
            source.write_text(r"""
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
volatile int sink;
__attribute__((noinline)) int negative(void) { sink += 1; return 11; }
__attribute__((noinline)) int positive(void) { sink += 2; return 22; }
__attribute__((noinline)) int fallback(void) { sink += 3; return 33; }
__attribute__((noinline)) int sw32(int x) {
    switch (x) {
    case -1: return negative();
    case 7: return positive();
    case 5:
    case 6: return positive() + 1;
    default: return fallback();
    }
}
__attribute__((noinline)) int sw64(uint64_t x) {
    switch (x) {
    case UINT64_MAX: return negative();
    case 7: return positive();
    case UINT64_C(9223372036854775809): return positive() + 2;
    default: return fallback();
    }
}
__attribute__((noinline)) int signed_cmp(int x) {
    if (x < -7) { sink += 10; sink += 20; return negative(); }
    return fallback();
}
__attribute__((noinline)) int unsigned_cmp(unsigned x) {
    if (x < 7U) return positive();
    return fallback();
}
__attribute__((noinline)) int ordered_cmp(float x) {
    if (x < 1.5f) return positive();
    return fallback();
}
__attribute__((noinline)) int unordered_cmp(double x) {
    if (x != 0.0) return positive();
    return fallback();
}
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    uint64_t value = *(const uint64_t *)data;
    sw32((int)value); sw64(value);
    signed_cmp((int)value); unsigned_cmp((unsigned)value);
    ordered_cmp((float)value); unordered_cmp((double)value);
    return 0;
}
int main(int argc, char **argv) {
    uint64_t value = strtoull(argv[1], 0, 0);
    LLVMFuzzerTestOneInput((const unsigned char *)&value, sizeof(value));
    return 0;
}
""")
            raw, before, after, binary = (root / name for name in ("raw.bc", "before.bc", "after.bc", "fixture"))
            env = dict(os.environ, ENABLE_MY_INSTRUMENTATION="false", AGENTGEN_PLUGIN_ENABLE="0")
            subprocess.run([args.llvm_bin / "clang", "-O0", "-g", "-Xclang", "-disable-O0-optnone",
                            "-emit-llvm", "-c", source, "-o", raw], env=env, check=True, capture_output=True)
            subprocess.run([args.llvm_bin / "opt", "-passes=mem2reg", raw, "-o", before],
                           env=env, check=True, capture_output=True)
            instrument_env = dict(env, AGENTGEN_PLUGIN_ENABLE="1", MY_OUTPUT_FILE_NAME=str(binary))
            self.instrument(before, after, instrument_env)
            subprocess.run([args.llvm_bin / "clang", after, args.runtime, "-o", binary],
                           env=env, check=True, capture_output=True)
            static = json.loads(Path(str(binary) + ".staticinfo.json").read_text())
            functions = {f["name"]: f["func_index"] for f in static["Funcs"] if f}
            jumps = {name: next(j for j in static["Jumps"] if j.get("func_index") == functions[name])
                     for name in ("sw32", "sw64", "signed_cmp", "unsigned_cmp", "ordered_cmp", "unordered_cmp")}
            for name, predicate, kind in (("signed_cmp", "slt", "icmp"), ("unsigned_cmp", "ult", "icmp"),
                                           ("ordered_cmp", "olt", "fcmp"), ("unordered_cmp", "une", "fcmp")):
                jump = jumps[name]
                self.assertEqual((jump["condition_kind"], jump["predicate"]), (kind, predicate))
                self.assertEqual(jump["ir_confidence"], "ir_exact")
                self.assertEqual(jump["source_mapping"], "source_unknown")
                self.assertEqual(jump["operands"][0]["argument_index"], 0)
                arms = {a["arm_kind"]: a for a in jump["arms"]}
                self.assertEqual(arms["true"]["raw_direction"], 1)
                self.assertEqual(arms["false"]["raw_direction"], 0)
                for arm in arms.values():
                    self.assertGreater(arm["edge_dominated_blocks"], 0)
                    self.assertGreaterEqual(arm["reachable_blocks"], arm["edge_dominated_blocks"])
                    self.assertTrue(arm["exclusive_source_lines"])
                    self.assertTrue(all(l["file"] == str(source) for l in arm["exclusive_source_lines"]))
                    self.assertIn("target_block_id", arm)
                    self.assertIn("target_source", arm)
                    self.assertTrue(arm["direct_callees"])
            self.assertEqual(jumps["signed_cmp"]["operands"][1]["constant_bits"].lower(), "0xfffffff9")
            self.assertEqual(jumps["ordered_cmp"]["operands"][1]["constant_bits"].lower(), "0x3fc00000")
            self.assertEqual(jumps["ordered_cmp"]["operands"][1]["bitwidth"], 32)
            # Shared successor edges are not individually dominating, even if
            # that successor block dominates its descendants.
            shared = [a for a in jumps["sw32"]["arms"] if a.get("case_value", "").lower() in ("0x00000005", "0x00000006")]
            self.assertEqual(len(shared), 2)
            self.assertEqual(shared[0]["target_block_id"], shared[1]["target_block_id"])
            self.assertTrue(all(a["edge_dominated_blocks"] == 0 and not a["exclusive_source_lines"] for a in shared))
            for value in ("-1", "7", "0", "9223372036854775809"):
                shm = root / ("shm" + value)
                subprocess.run([binary, value], env=dict(env, MY_DYNAMIC_INFO_FILE=str(shm)), check=True, capture_output=True)
                records = self.read_switch_extension(shm)
                for name, width in (("sw32", 32), ("sw64", 64)):
                    jump = jumps[name]
                    bits = int(value) & ((1 << width) - 1)
                    expected = next((a for a in jump["arms"] if a["arm_kind"] == "case" and int(a["case_value"], 16) == bits),
                                    next(a for a in jump["arms"] if a["arm_kind"] == "default"))
                    slot = static["APIs"].index(functions[name]) + 1
                    hits = [r for r in records if r[0] == slot and r[1] == jump["jump_id"]]
                    self.assertEqual(len(hits), 1)
                    self.assertEqual((hits[0][2], hits[0][3], hits[0][4], hits[0][6], hits[0][7]),
                                     (expected["arm_id"], 1, width, bits, 1))
                    # Legacy boolean counters for this switch remain untouched.
                    with shm.open("rb") as data:
                        data.seek(slot * (1 << 19) * 2 + jump["jump_id"] * 2)
                        self.assertEqual(data.read(2), b"\0\0")
            # Static call paths use typed arm IDs, including default vs case -1.
            for name in ("sw32", "sw64"):
                paths = static["CallGraph"][str(functions[name])]
                neg = paths[str(functions["negative"])][0][0]
                default = paths[str(functions["fallback"])][0][0]
                self.assertNotEqual(neg["arm_id"], default["arm_id"])
                self.assertEqual(default["arm_id"], 0)

    def test_inline_foreign_file_does_not_inflate_function_range_or_arm_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fixture.c"
            header = root / "foreign.h"
            header.write_text('#line 9000 "foreign.h"\nstatic __attribute__((always_inline)) inline int helper(int x) { volatile int v=x; return v+1; }\n')
            source.write_text('#include "foreign.h"\n#include <stddef.h>\n'
                              '__attribute__((noinline)) int api(int x) { if (x) return helper(x); return 0; }\n'
                              'int LLVMFuzzerTestOneInput(const unsigned char *p, size_t n) { return api(*p); }\n')
            before, after = root / "before.bc", root / "after.bc"
            env = dict(os.environ, ENABLE_MY_INSTRUMENTATION="false", AGENTGEN_PLUGIN_ENABLE="0")
            subprocess.run([args.llvm_bin / "clang", "-O0", "-g", "-emit-llvm", "-c", source, "-o", before],
                           env=env, check=True, capture_output=True)
            self.instrument(before, after, dict(env, AGENTGEN_PLUGIN_ENABLE="1", MY_OUTPUT_FILE_NAME=str(root / "fixture")))
            static = json.loads((root / "fixture.staticinfo.json").read_text())
            api = next(f for f in static["Funcs"] if f.get("name") == "api")
            self.assertLess(api["end_line"], 9000)
            jumps = [j for j in static["Jumps"] if j.get("func_index") == api["func_index"]]
            self.assertTrue(jumps)
            self.assertTrue(all(l["file"] == str(source) and l["line"] < 9000
                                for j in jumps for a in j["arms"] for l in a["exclusive_source_lines"]))

    def test_invoke_windows_funclet_ir(self):
        # No Windows SDK or runtime is needed to verify EH IR and funclet bundles.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fixture.cc"
            source.write_text(r'''
extern "C" __declspec(noinline) int api(int x) {
    if (x) throw x;
    return x;
}
struct Guard { __declspec(noinline) ~Guard() {} };
extern "C" int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long long size) {
    try { Guard guard; return api(*data); }
    catch (...) { return api(0); }
}
''')
            before, after = root / "before.bc", root / "after.bc"
            env = dict(os.environ, ENABLE_MY_INSTRUMENTATION="false")
            subprocess.run([args.llvm_bin / "clang++", "--target=x86_64-pc-windows-msvc",
                            "-O0", "-g", "-fexceptions", "-fcxx-exceptions",
                            "-emit-llvm", "-c", source, "-o", before],
                           env=env, check=True, capture_output=True)
            env.update(ENABLE_MY_INSTRUMENTATION="true", MY_OUTPUT_FILE_NAME=str(root / "fixture"))
            self.instrument(before, after, env)
            ir = subprocess.run([args.llvm_bin / "llvm-dis", after, "-o", "-"],
                                check=True, capture_output=True, text=True).stdout
            self.assertIn("cleanuppad", ir)
            self.assertRegex(ir, r'call void @__my_instr_api_exit[^\n]+"funclet"')
            self.assertRegex(ir, r'call void @__my_instr_api_enter[^\n]+"funclet"')

    def test_driver_edges_api_slots_and_branch_directions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fixture.c"
            source.write_text("""
#include <stddef.h>
__attribute__((noinline)) int leaf(void) { return 1; }
__attribute__((noinline)) int api(unsigned char x) {
    if (x == 7) return leaf();
    return 0;
}
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    if (size == 0) return 0;
    return api(data[0]);
}
int main(int argc, char **argv) {
    unsigned char input = argc > 1 ? 8 : 7;
    LLVMFuzzerTestOneInput(&input, 1);
    return 0;
}
""")
            before, after, binary = (root / name for name in ("before.bc", "after.bc", "fixture"))
            env = dict(os.environ, ENABLE_MY_INSTRUMENTATION="false")
            subprocess.run([args.llvm_bin / "clang", "-O0", "-g", "-emit-llvm", "-c",
                            source, "-o", before], env=env, check=True, capture_output=True)
            env.update(ENABLE_MY_INSTRUMENTATION="true", MY_OUTPUT_FILE_NAME=str(binary))
            subprocess.run([args.llvm_bin / "opt", f"-load-pass-plugin={args.plugin}",
                            "-passes=agentgen-instrumentation,verify", "-verify-each", before, "-o", after],
                           env=env, check=True, capture_output=True)
            subprocess.run([args.llvm_bin / "clang", after, args.runtime, "-o", binary],
                           env=env, check=True, capture_output=True)
            static = json.loads(Path(str(binary) + ".staticinfo.json").read_text())
            functions = {f["name"]: f["func_index"] for f in static["Funcs"] if f}
            entry, api, leaf = (functions[name] for name in ("LLVMFuzzerTestOneInput", "api", "leaf"))
            self.assertEqual(static["CallGraph"][str(entry)][str(api)], [[]])
            self.assertEqual(static["APIs"], [api])
            self.assertNotEqual(api, 1)  # API slot 1 is not function ID 1.
            jump = next(j for j in static["Jumps"] if j.get("func_index") == api)["jump_id"]
            branch_size, functions_start = (1 << 19) * 2, 128 * (1 << 19) * 2
            for direction, command in [(1, [binary]), (0, [binary, "false"])]:
                shm = root / f"shm-{direction}"
                subprocess.run(command, env=dict(env, MY_DYNAMIC_INFO_FILE=str(shm)),
                               check=True, capture_output=True)
                with shm.open("rb") as counters:
                    counters.seek(branch_size + jump * 2)
                    self.assertEqual(counters.read(2), bytes([1 - direction, direction]))
                    counters.seek(functions_start + (1 << 20) + api)
                    self.assertEqual(counters.read(1), b"\x01")
                    counters.seek(functions_start + (1 << 20) + leaf)
                    self.assertEqual(counters.read(1), bytes([direction]))

    def test_invoke_normal_phi_shared_landingpad_and_exception_context(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fixture.cc"
            source.write_text(r"""
#include <vector>
#include <cstddef>
extern "C" void __my_instr_function_enter(long);
extern "C" int external(int);
extern "C" __attribute__((noinline)) int api_a(int x) {
    if (x == 1) throw x;
    return x + 1;
}
extern "C" __attribute__((noinline)) int api_b(int x) {
    if (x == 2) throw x;
    return x + 2;
}
extern "C" int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    int result = 0;
    try {
        std::vector<int> values(size);
        if (*data == 4) external(*data);
        result = (*data & 1) ? api_a(*data) : api_b(*data);
        __my_instr_function_enter(10000);
        values[0] = result;
    } catch (...) {
        __my_instr_function_enter(10000);
    }
    __my_instr_function_enter(10000);
    return result;
}
int main() {
    for (unsigned char input = 0; input <= 4; ++input)
        LLVMFuzzerTestOneInput(&input, 1);
    return 0;
}
""")
            external = root / "external.cc"
            external.write_text('extern "C" int external(int x) { throw x; }')
            raw, before, after, binary = (root / name for name in (
                "raw.bc", "before.bc", "after.bc", "fixture"))
            env = dict(os.environ, ENABLE_MY_INSTRUMENTATION="false")
            subprocess.run([args.llvm_bin / "clang++", "-O0", "-g", "-Xclang",
                            "-disable-O0-optnone", "-emit-llvm", "-c", source, "-o", raw],
                           env=env, check=True, capture_output=True)
            subprocess.run([args.llvm_bin / "opt", "-passes=mem2reg,simplifycfg", raw,
                            "-o", before], env=env, check=True, capture_output=True)
            ir = subprocess.run([args.llvm_bin / "llvm-dis", before, "-o", "-"],
                                check=True, capture_output=True, text=True).stdout
            entry = ir.split("define dso_local i32 @LLVMFuzzerTestOneInput", 1)[1].split("\n}", 1)[0]
            destinations = re.findall(r"to label %(\S+) unwind label %(\S+)", entry)
            self.assertGreater(max(Counter(n for n, _ in destinations).values()), 1)
            self.assertGreater(max(Counter(u for _, u in destinations).values()), 1)
            self.assertIn("phi i32", entry)
            self.assertRegex(entry, r"invoke i32 @api_a")
            self.assertRegex(entry, r"invoke i32 @api_b")
            env.update(ENABLE_MY_INSTRUMENTATION="true", MY_OUTPUT_FILE_NAME=str(binary))
            self.instrument(before, after, env)
            subprocess.run([args.llvm_bin / "clang++", after, external, args.runtime,
                            "-o", binary], env=env, check=True, capture_output=True)
            static = json.loads(Path(str(binary) + ".staticinfo.json").read_text())
            functions = {f["name"]: f["func_index"] for f in static["Funcs"] if f}
            self.assertTrue(any(d.get("control_kind") == "invoke"
                                for site in static["CallSites"] for d in site["control_dependencies"]))
            shm = root / "shm"
            subprocess.run([binary], env=dict(env, MY_DYNAMIC_INFO_FILE=str(shm)),
                           check=True, capture_output=True)
            with shm.open("rb") as counters:
                for name in ("api_a", "api_b"):
                    function_id = functions[name]
                    self.assertIn(function_id, static["APIs"])
                    slot = static["APIs"].index(function_id) + 1
                    offset = 128 * (1 << 19) * 2 + slot * (1 << 20)
                    counters.seek(offset + function_id)
                    self.assertEqual(counters.read(1), b"\x02")
                    # Markers after normal return, cleanup and catch must never
                    # retain either library API's context.
                    counters.seek(offset + 10000)
                    self.assertEqual(counters.read(1), b"\x00")


unittest.main(argv=[__file__])
