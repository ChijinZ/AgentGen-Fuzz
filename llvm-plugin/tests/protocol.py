"""Exercise the pass -> runtime ABI without rebuilding LLVM itself."""
import argparse
from collections import Counter
import json
import os
import re
from pathlib import Path
import subprocess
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
            self.assertEqual(static["pass_version"], "1.0.0")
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
