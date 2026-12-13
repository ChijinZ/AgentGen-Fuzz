fn batch2_switch_fixture() -> StaticInfoFromInstrumentation {
    let mut info = fixture();
    let jump = &mut info.jumps[1];
    jump.jump_type = "switch".into();
    jump.branch_metadata = serde_json::from_value(serde_json::json!({
        "condition_kind": "switch", "condition_bitwidth": 32, "ir_confidence": "ir_exact",
        "source_mapping": "source_unknown", "operands": [{"type": "i32", "bitwidth": 32, "argument_index": 0}],
        "arms": [
            {"arm_id": 0, "arm_kind": "default", "raw_direction": 0, "edge_dominated_blocks": 1,
                "reachable_blocks": 4, "exclusive_source_lines": [{"file": "/fixture/src/lib.c", "line": 8}]},
            {"arm_id": 1, "arm_kind": "case", "raw_direction": 1, "case_bitwidth": 32, "case_value": "0xffffffff",
                "edge_dominated_blocks": 2, "reachable_blocks": 5, "exclusive_source_lines": [
                    {"file": "/fixture/src/lib.c", "line": 4}, {"file": "/fixture/src/lib.c", "line": 5},
                    {"file": "/fixture/src/lib.c", "line": 5}, {"file": "/usr/include/external.h", "line": 99}]},
            {"arm_id": 2, "arm_kind": "case", "raw_direction": 2, "case_bitwidth": 32, "case_value": "0x00000007",
                "edge_dominated_blocks": 1, "reachable_blocks": 3, "exclusive_source_lines": [{"file": "/fixture/src/lib.c", "line": 7}]}
        ]
    })).unwrap();
    info.call_graph.get_mut(&1).unwrap().insert(
        3,
        HashSet::from([vec![ConditionalJump {
            jump_id: 1,
            jump_type: "switch".into(),
            jump_direction: 1,
            arm_id: Some(1),
        }]]),
    );
    info
}

fn batch2_switch_dynamic(arm: u32) -> DynamicInfoForAnalysis {
    let mut dynamic = DynamicInfoForAnalysis {
        switch_measurement_complete: Some(true),
        ..Default::default()
    };
    dynamic.traces_for_function.entry(1).or_default().insert(
        &vec![DynamicJumpInfo {
            jump_id: 1,
            switch_arm_counts: HashMap::from([(arm, 1)]),
            ..Default::default()
        }],
        4,
        1,
    );
    dynamic
}

#[test]
fn batch2_typed_switch_frontier_inter_intra_feedback_and_legacy_normalization() {
    let info = batch2_switch_fixture();
    let mut dynamic = batch2_switch_dynamic(2);
    let mut frontier = find_intraprocedural_branch_bottlenecks(&info, &dynamic);
    assert_eq!(frontier.len(), 2);
    let mut targets = Vec::new();
    while let Some(target) = frontier.pop_min() {
        targets.push(target);
    }
    assert_ne!(
        targets[0].most_relevant_path[0].arm_id,
        targets[1].most_relevant_path[0].arm_id
    );
    for target in &targets {
        assert!(!target.is_covered(&dynamic));
        assert_eq!(
            TargetFeedback::from_dynamic(target, &dynamic, 4).direction_hit,
            Some(false)
        );
    }
    let mut inter = collect_branch_bottlenecks(&[3], &info, &dynamic, &[3]);
    assert_eq!(inter.len(), 1);
    assert_eq!(
        inter.pop_min().unwrap().most_relevant_path[0].arm_id,
        Some(1)
    );
    let negative = targets
        .iter()
        .find(|t| t.most_relevant_path[0].arm_id == Some(1))
        .unwrap();
    let default = targets
        .iter()
        .find(|t| t.most_relevant_path[0].arm_id == Some(0))
        .unwrap();
    dynamic.traces_for_function.get_mut(&1).unwrap().insert(
        &vec![DynamicJumpInfo {
            jump_id: 1,
            switch_arm_counts: HashMap::from([(1, 10)]),
            ..Default::default()
        }],
        4,
        1,
    );
    assert!(negative.is_covered_by_driver(&dynamic, 4));
    assert!(!default.is_covered(&dynamic));
    assert_eq!(
        TargetFeedback::from_dynamic(negative, &dynamic, 4).direction_hit,
        Some(true)
    );
    assert!(collect_branch_bottlenecks(&[3], &info, &dynamic, &[3]).is_empty());
    dynamic.switch_measurement_complete = Some(false);
    assert_eq!(
        TargetFeedback::from_dynamic(default, &dynamic, 4).direction_hit,
        None
    );
    assert_eq!(
        TargetFeedback::from_dynamic(negative, &dynamic, 4).direction_hit,
        Some(true)
    );
    assert!(find_intraprocedural_branch_bottlenecks(&info, &dynamic).is_empty());

    for bits in [u64::MAX, u64::from(u32::MAX)] {
        let mut raw = DynamicInfoFromInstrumentation {
            switch_measurement_complete: Some(true),
            jumps_within_api_execution: HashMap::from([(
                1,
                HashMap::from([(
                    1,
                    DynamicJumpInfo {
                        jump_id: 1,
                        switch_operand_counts: HashMap::from([(bits, 1)]),
                        ..Default::default()
                    },
                )]),
            )]),
            ..Default::default()
        };
        info.normalize_switch_observations(&mut raw);
        let hit = &raw.jumps_within_api_execution[&1][&1];
        assert_eq!(hit.switch_arm_counts, HashMap::from([(1, 1)]));
        assert!(hit.switch_jump_count.is_empty());
        assert!(hit.switch_operand_counts.is_empty());
    }
    // With legacy metadata, raw -1 bits cannot prove the default arm.
    let hit = DynamicJumpInfo {
        jump_id: 1,
        switch_operand_counts: HashMap::from([(u64::MAX, 1)]),
        ..Default::default()
    };
    assert!(!hit.hits(&ConditionalJump {
        jump_id: 1,
        jump_type: "switch".into(),
        jump_direction: -1,
        arm_id: None
    }));
}

#[test]
fn batch2_arm_gain_uses_file_line_difference_and_keeps_unmeasured_distinct() {
    use crate::feedback::clang_coverage::SourceCoverage;
    let mut info = batch2_switch_fixture();
    let path = &info.call_graph[&1][&3].iter().next().unwrap().clone();
    assert_eq!(info.arm_gain(path), Some(2)); // static exclusive upper bound
    let mut measured = SourceCoverage::default();
    measured.measured_files.insert("/fixture/src/lib.c".into());
    measured.covered_lines.insert(SourceLine {
        file: "/fixture/src/lib.c".into(),
        line: 4,
    });
    // Same line number in another file is separate evidence.
    measured.covered_lines.insert(SourceLine {
        file: "/fixture/another.c".into(),
        line: 5,
    });
    info.refresh_arm_gains(Some(&measured));
    let arm = &info.jumps[1].branch_metadata.arms[1];
    assert_eq!(arm.exclusive_uncovered_lines, Some(1));
    assert_eq!(arm.exclusive_covered_lines, Some(1));
    assert!(arm.source_lines_measured);
    assert_eq!(arm.reachable_blocks, Some(5));
    assert_eq!(info.arm_gain(path), Some(1));
    info.refresh_arm_gains(Some(&SourceCoverage::default()));
    assert!(!info.jumps[1].branch_metadata.arms[1].source_lines_measured);
    assert_eq!(
        info.jumps[1].branch_metadata.arms[1].exclusive_uncovered_lines,
        None
    );
    info.jumps[1].branch_metadata = Default::default();
    assert_eq!(info.arm_gain(path), None); // legacy function estimate stays available
}

#[test]
fn batch2_switch_extension_reader_rejects_partial_and_preserves_legacy_prefix() {
    use std::io::{Seek, SeekFrom};
    let mut file = tempfile::NamedTempFile::new().unwrap();
    const EXT_SIZE: usize = 64 + 65536 * 48;
    file.as_file_mut()
        .set_len((SHM_SIZE + EXT_SIZE) as u64)
        .unwrap();
    let mut ext = vec![0u8; EXT_SIZE];
    ext[..8].copy_from_slice(b"AGSW0001");
    ext[8..12].copy_from_slice(&1u32.to_le_bytes());
    ext[12..16].copy_from_slice(&48u32.to_le_bytes());
    ext[16..20].copy_from_slice(&65536u32.to_le_bytes());
    for (index, (arm, kind, width, bits)) in
        [(1u32, 1u32, 64u32, u64::MAX), (0, 2, 0, u32::MAX as u64)]
            .iter()
            .enumerate()
    {
        let record = &mut ext[64 + index * 48..64 + (index + 1) * 48];
        record[0..4].copy_from_slice(&1u32.to_le_bytes());
        record[4..8].copy_from_slice(&1u32.to_le_bytes());
        record[8..12].copy_from_slice(&arm.to_le_bytes());
        record[12..16].copy_from_slice(&kind.to_le_bytes());
        record[16..20].copy_from_slice(&width.to_le_bytes());
        record[24..32].copy_from_slice(&bits.to_le_bytes());
        record[32..40].copy_from_slice(&3u64.to_le_bytes());
    }
    file.seek(SeekFrom::Start(SHM_SIZE as u64)).unwrap();
    file.write_all(&ext).unwrap();
    let read = MyInstrumentationMonitor::try_read_dynamic_info_from_file(file.path()).unwrap();
    assert_eq!(read.switch_measurement_complete, Some(true));
    let hit = &read.jumps_within_api_execution[&1][&1];
    assert_eq!(hit.switch_arm_counts[&1], 3);
    assert_eq!(hit.switch_operand_counts[&(u32::MAX as u64)], 3);
    assert_eq!(hit.jump_true_count, 0);
    assert_eq!(hit.jump_false_count, 0);
    // A nonzero dropped counter prevents declaring absent arms uncovered.
    file.seek(SeekFrom::Start((SHM_SIZE + 24) as u64)).unwrap();
    file.write_all(&1u64.to_le_bytes()).unwrap();
    let read = MyInstrumentationMonitor::try_read_dynamic_info_from_file(file.path()).unwrap();
    assert_eq!(read.switch_measurement_complete, Some(false));
    file.as_file_mut().set_len((SHM_SIZE + 20) as u64).unwrap();
    assert!(MyInstrumentationMonitor::try_read_dynamic_info_from_file(file.path()).is_err());
}

#[test]
fn batch2_llvm_file_segments_preserve_covered_line_sets_and_summary_unknown() {
    use crate::feedback::clang_coverage::CodeCoverage;
    let totals = serde_json::json!({"branches": {"count":0,"covered":0,"percent":0},
        "functions": {"count":0,"covered":0,"percent":0}, "regions": {"count":0,"covered":0,"percent":0},
        "lines": {"count":0,"covered":0,"percent":0}});
    let cov = CodeCoverage::from_slice(
        &serde_json::to_vec(&serde_json::json!({"data":[{
        "totals":totals, "files":[{"filename":"/fixture/lib.c", "segments":[
            [3,2,7,true,true,false], [5,1,0,true,true,false],
            [5,7,2,true,true,true], [6,1,1,true,true,false], [7,1,0,false,false,false]
        ]}]}]}))
        .unwrap(),
    )
    .unwrap();
    let lines = cov.source_coverage();
    assert_eq!(
        lines
            .covered_lines
            .iter()
            .map(|l| l.line)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([3, 4, 6])
    );
    let summary = CodeCoverage::from_slice(
        &serde_json::to_vec(&serde_json::json!({"data":[{"totals":totals,
        "files":[{"filename":"/fixture/lib.c"}]}]}))
        .unwrap(),
    )
    .unwrap();
    assert!(summary.source_coverage().measured_files.is_empty());
}

#[test]
fn batch2_switch_real_runtime_reader_end_to_end() {
    use std::process::Command;
    let root_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let llvm = std::env::var_os("AGENTGEN_TEST_LLVM_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                .join("llvm/llvm-17/release/INSTALL/bin")
        });
    let runtime = std::env::var_os("INSTRUMENTATION_RUNTIME_LIB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| root_dir.join("../llm_solver/target/release/libinstrument_runtime.so"));
    let plugin = std::env::var_os("AGENTGEN_TEST_PASS_PLUGIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| root_dir.join("llvm-plugin/build/libAgentGenInstrumentation.so"));
    if !llvm.join("clang").exists() || !runtime.exists() || !plugin.exists() {
        eprintln!("SKIP switch e2e: build llvm-plugin/runtime and set AGENTGEN_TEST_LLVM_BIN");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("fixture.c");
    let binary = dir.path().join("fixture");
    std::fs::write(&source, r#"
#include <stddef.h>
extern void __my_instr_switch_operand(long, long);
__attribute__((noinline)) int a_api(int x) {
    __my_instr_switch_operand(1, (unsigned)x);
    switch(x) {
    case -1: return 11;
    case 1: return 22;
    default: return 33;
    }
}
int LLVMFuzzerTestOneInput(const unsigned char *p, size_t n) { return a_api(*(const int *)p); }
int main(int argc, char **argv) { int x = argc-2; LLVMFuzzerTestOneInput((const unsigned char *)&x, sizeof(x)); return 0; }
"#).unwrap();
    let output = Command::new(root_dir.join("tools/agentgen-clang"))
        .args(["-O0", "-g"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .env("AGENTGEN_REAL_CLANG", llvm.join("clang"))
        .env("AGENTGEN_LLVM_PLUGIN_PATH", &plugin)
        .env("INSTRUMENTATION_RUNTIME_LIB_PATH", &runtime)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut info: StaticInfoFromInstrumentation =
        serde_json::from_slice(&std::fs::read(binary.with_extension("staticinfo.json")).unwrap())
            .unwrap();
    info.source_scope.source_roots.push(dir.path().into());
    let jump = info.jumps.iter().find(|j| j.jump_type == "switch").unwrap();
    assert_eq!(jump.jump_id, 1);
    let jump_id = jump.jump_id;
    let function = jump.func_index;
    let identity_funcs: HashMap<_, _> = (0..info.funcs.len()).map(|id| (id, id)).collect();
    let identity_jumps: HashMap<_, _> = (0..info.jumps.len()).map(|id| (id, id)).collect();
    let mut aggregate = DynamicInfoForAnalysis::default();
    for (args, kind, bits) in [
        (0, "case", u32::MAX as u64),
        (1, "default", 0),
        (2, "case", 1),
    ] {
        let bitmap = dir.path().join(format!("bitmap{args}"));
        let output = Command::new(&binary)
            .args(vec!["x"; args])
            .env("MY_DYNAMIC_INFO_FILE", &bitmap)
            .output()
            .unwrap();
        assert!(output.status.success());
        let mut raw = MyInstrumentationMonitor::try_read_dynamic_info_from_file(&bitmap)
            .unwrap()
            .resolve_api_slots(&info.apis)
            .unwrap();
        let hit = &raw.jumps_within_api_execution[&function][&jump_id];
        assert_eq!(hit.switch_operand_counts.get(&bits), Some(&1));
        info.normalize_switch_observations(&mut raw);
        let hit = &raw.jumps_within_api_execution[&function][&jump_id];
        let arm = &info.jumps[jump_id]
            .branch_metadata
            .arms
            .iter()
            .find(|a| {
                if kind == "default" {
                    a.arm_kind == kind
                } else {
                    a.arm_kind == kind
                        && a.case_value.as_ref().is_some_and(|v| {
                            u64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap() == bits
                        })
                }
            })
            .unwrap();
        assert_eq!(hit.switch_arm_counts, HashMap::from([(arm.arm_id, 2)]));
        aggregate.update_from_dynamic_info(raw, &info, &identity_funcs, &identity_jumps, args);
        if args == 0 {
            assert_eq!(
                find_intraprocedural_branch_bottlenecks(&info, &aggregate).len(),
                2
            );
        }
        std::fs::remove_file(bitmap).unwrap();
    }
    assert_eq!(
        aggregate.observed_directions(function, jump_id, None).len(),
        3
    );
    assert!(find_intraprocedural_branch_bottlenecks(&info, &aggregate).is_empty());
}
