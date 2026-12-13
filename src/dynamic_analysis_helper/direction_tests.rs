//! Compile C with the configured LLVM pass, write counters through the real
//! Rust runtime, and decode them using the production reader. No LLM required.
use super::*;
use std::process::Command;

fn checked(cmd: &mut Command) -> std::process::Output {
    let output = cmd.output().expect("launch calibration command");
    assert!(
        output.status.success(),
        "{cmd:?}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn branch_direction_calibration_end_to_end() {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    let llvm = std::env::var_os("AGENTGEN_TEST_LLVM_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            [
                home.join("llvm/llvm-17/release/INSTALL/bin"),
                PathBuf::from("/usr/lib/llvm-17/bin"),
            ]
            .into_iter()
            .chain(std::env::split_paths(
                &std::env::var_os("PATH").unwrap_or_default(),
            ))
            .find(|dir| {
                dir.join("clang").exists()
                    && dir.join("opt").exists()
                    && Command::new(dir.join("clang"))
                        .arg("--version")
                        .output()
                        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("version 17."))
            })
        })
        .unwrap_or_default();
    let runtime = std::env::var_os("INSTRUMENTATION_RUNTIME_LIB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../llm_solver/target/release/libinstrument_runtime.so")
        });
    if !llvm.join("clang").exists() || !runtime.exists() {
        eprintln!("SKIP LLVM direction calibration: set AGENTGEN_TEST_LLVM_BIN and INSTRUMENTATION_RUNTIME_LIB_PATH");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    // Keep jump IDs 123/124 stable in the unoptimized fixture, matching the
    // cJSON !item / !newitem regression. Each predicate has a distinct path.
    let padding = (0..122)
        .map(|i| format!("if (x == {i}) yes({i});\n"))
        .collect::<String>();
    let source = format!(
        r#"
#include <stddef.h>
volatile int sink, allocation_fails;
__attribute__((noinline)) void *z_allocate(void *p) {{ return allocation_fails ? NULL : p; }}
__attribute__((noinline)) void yes(int n) {{ sink += n; }}
__attribute__((noinline)) void no(int n) {{ sink -= n; }}
__attribute__((noinline)) int a_padding(int x) {{ {padding} return x; }}
__attribute__((noinline)) int b_cjson_regression(void *item) {{
    if (!item) {{ no(123); return 0; }}
    void *newitem = z_allocate(item);
    if (!newitem) {{ no(124); return 0; }}
    yes(123); return 1;
}}
__attribute__((noinline)) int positive(int x) {{ if (x > 0) {{ yes(11); return 1; }} no(12); return 0; }}
__attribute__((noinline)) int negated(void *ptr) {{ if (!ptr) {{ yes(21); return 1; }} no(22); return 0; }}
__attribute__((noinline)) int nullcheck(void *ptr) {{ if (ptr == NULL) {{ yes(31); return 1; }} no(32); return 0; }}
__attribute__((noinline)) int compound(int x, void *ptr) {{ if (x > 0 && ptr) {{ yes(41); return 1; }} no(42); return 0; }}
__attribute__((noinline)) int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {{
    int x = data[0] ? -1 : 1;
    void *ptr = data[0] == 1 ? NULL : (void*)data;
    allocation_fails = data[0] == 2;
    (void)a_padding(x);
    int result = b_cjson_regression(ptr);
    result |= positive(x) << 1;
    result |= negated(ptr) << 2;
    result |= nullcheck(ptr) << 3;
    result |= compound(x,ptr) << 4;
    return result;
}}
int main(int argc, char **argv) {{ unsigned char d = argc-1; return LLVMFuzzerTestOneInput(&d,1) != (d == 0 ? 19 : d == 1 ? 12 : 0); }}
"#
    );
    let c = root.path().join("directions.c");
    std::fs::write(&c, &source).unwrap();
    for optimization in ["-O0", "-O2"] {
        let binary = root.path().join(optimization);
        if let Some(plugin) = std::env::var_os("AGENTGEN_TEST_PASS_PLUGIN") {
            let before = binary.with_extension("raw.bc");
            let after = binary.with_extension("instrumented.bc");
            checked(
                Command::new(llvm.join("clang"))
                    .args(["-g", optimization, "-emit-llvm", "-c"])
                    .arg(&c)
                    .arg("-o")
                    .arg(&before)
                    .env("ENABLE_MY_INSTRUMENTATION", "false"),
            );
            checked(
                Command::new(llvm.join("opt"))
                    .arg(format!(
                        "-load-pass-plugin={}",
                        PathBuf::from(plugin).display()
                    ))
                    .args(["-passes=agentgen-instrumentation,verify", "-verify-each"])
                    .arg(&before)
                    .arg("-o")
                    .arg(&after)
                    .env("ENABLE_MY_INSTRUMENTATION", "false")
                    .env("AGENTGEN_PLUGIN_ENABLE", "1")
                    .env("MY_OUTPUT_FILE_NAME", &binary),
            );
            checked(
                Command::new(llvm.join("clang"))
                    .arg(after)
                    .arg(&runtime)
                    .arg("-o")
                    .arg(&binary)
                    .env("ENABLE_MY_INSTRUMENTATION", "false"),
            );
        } else {
            checked(
                Command::new(llvm.join("clang"))
                    .args(["-g", optimization, "-flto", "-fuse-ld=lld"])
                    .arg(&c)
                    .arg(&runtime)
                    .arg("-o")
                    .arg(&binary)
                    .env("ENABLE_MY_INSTRUMENTATION", "true")
                    .env("MY_OUTPUT_FILE_NAME", &binary),
            );
        }
        let local: StaticInfoFromInstrumentation = serde_json::from_slice(
            &std::fs::read(binary.with_extension("staticinfo.json")).unwrap(),
        )
        .unwrap();
        local.validate_protocol().unwrap();
        let direction_confidence = if local.capabilities.iter().any(|c| c == "structured_branches") {
            "ir_exact"
        } else {
            "ir_raw"
        };
        assert!(
            !local.jumps.is_empty(),
            "installed LLVM must have the pass enabled"
        );
        let mut baseline = local.clone();
        baseline.source_scope.source_roots.push(root.path().into());
        let (funcs, jumps) = baseline.calibrate_and_update_from(&local);
        let ir = checked(
            Command::new(llvm.join("llvm-dis"))
                .arg(binary.with_extension("before_instr.bc"))
                .args(["-o", "-"]),
        );
        let ir = String::from_utf8(ir.stdout).unwrap();
        if optimization == "-O0" {
            let negated = ir
                .split("@negated(")
                .nth(1)
                .unwrap()
                .split("\n}")
                .next()
                .unwrap();
            assert!(negated.contains("icmp ne ptr"));
            let nullcheck = ir
                .split("@nullcheck(")
                .nth(1)
                .unwrap()
                .split("\n}")
                .next()
                .unwrap();
            assert!(nullcheck.contains("icmp eq ptr"));
        }
        for mode in 0..3 {
            let bitmap = root.path().join(format!("bitmap-{optimization}-{mode}"));
            let mut run = Command::new(&binary);
            for _ in 0..mode {
                run.arg("mode");
            }
            checked(run.env("MY_DYNAMIC_INFO_FILE", &bitmap));
            assert!(
                bitmap.exists(),
                "missing bitmap: {optimization} mode {mode}; API table {:?}",
                local.apis
            );
            let raw = MyInstrumentationMonitor::read_dynamic_info_from_file(&bitmap)
                .resolve_api_slots(&local.apis)
                .unwrap();
            let mut dynamic = DynamicInfoForAnalysis::default();
            dynamic.update_from_dynamic_info(raw, &baseline, &funcs, &jumps, mode);
            let id = |name: &str| {
                local
                    .funcs
                    .iter()
                    .find(|f| f.name == name)
                    .unwrap()
                    .func_index
            };
            for name in [
                "positive",
                "negated",
                "nullcheck",
                "compound",
                "b_cjson_regression",
            ] {
                assert!(dynamic.is_function_covered_by_driver(id(name), mode));
                assert!(!dynamic.is_function_covered_by_driver(id(name), mode + 10));
            }
            if optimization == "-O0" {
                for (name, expected) in [
                    ("positive", i64::from(mode == 0)),
                    ("negated", i64::from(mode != 1)),
                    ("nullcheck", i64::from(mode == 1)),
                ] {
                    let jump = local
                        .jumps
                        .iter()
                        .find(|j| j.func_index == id(name))
                        .unwrap();
                    assert_eq!(
                        dynamic.observed_directions(id(name), jump.jump_id, Some(mode)),
                        [expected],
                        "{name} mode {mode}"
                    );
                }
                let compound: Vec<_> = local
                    .jumps
                    .iter()
                    .filter(|j| j.func_index == id("compound"))
                    .collect();
                assert_eq!(compound.len(), 2);
                assert_eq!(
                    dynamic.observed_directions(id("compound"), compound[0].jump_id, Some(mode)),
                    [i64::from(mode == 0)]
                );
                assert_eq!(
                    dynamic.observed_directions(id("compound"), compound[1].jump_id, Some(mode)),
                    if mode == 0 { vec![1] } else { vec![] }
                );
                // cJSON regression IDs are stable in this fixture.
                let regression: Vec<_> = local
                    .jumps
                    .iter()
                    .filter(|j| {
                        j.func_index == id("b_cjson_regression")
                            && source
                                .lines()
                                .nth(j.line as usize - 1)
                                .unwrap()
                                .contains("if (!")
                    })
                    .collect();
                assert_eq!(
                    regression.iter().map(|j| j.jump_id).collect::<Vec<_>>(),
                    [123, 124]
                );
                for jump in regression {
                    let expected = if jump.jump_id == 123 {
                        vec![i64::from(mode != 1)]
                    } else if mode == 1 {
                        vec![]
                    } else {
                        vec![i64::from(mode != 2)]
                    };
                    assert_eq!(
                        dynamic.observed_directions(
                            id("b_cjson_regression"),
                            jump.jump_id,
                            Some(mode)
                        ),
                        expected
                    );
                }
            }
            baseline.refresh_observed_directions(&dynamic);
            let mut candidates = find_intraprocedural_branch_bottlenecks(&baseline, &dynamic);
            while let Some(target) = candidates.pop_min() {
                for condition in crate::agentgen::analysis::extract_uncovered_branch_conditions(
                    &target, &baseline,
                ) {
                    assert_eq!(condition.source_direction, None);
                    assert_eq!(condition.direction_confidence, direction_confidence);
                    assert!(!condition
                        .observed_directions
                        .contains(&condition.raw_direction));
                }
            }
            std::fs::remove_file(bitmap).unwrap();
        }
    }
}
