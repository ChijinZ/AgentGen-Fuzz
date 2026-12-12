#[test]
fn raw_frequency_provenance_survives_binary_normalization_and_resume() -> eyre::Result<()> {
    let mut s = StaticInfoFromInstrumentation::default();
    s.jumps = vec![
        InstrumentedJump::default(),
        InstrumentedJump {
            jump_id: 1,
            func_index: 1,
            ..Default::default()
        },
    ];
    let identity = HashMap::from([(1, 1)]);
    let mut dynamic = DynamicInfoForAnalysis::default();
    let first = input_content_id(b"same bytes");
    assert_eq!(first, input_content_id(b"same bytes"));
    assert_eq!(input_content_id(b"hello"), "fnv1a64-a430d84680aabd0b");
    for (input, driver, n) in [
        (first.clone(), 3, 255),
        (first.clone(), 3, 245),
        (input_content_id(b"other"), 4, 1000),
    ] {
        let raw = DynamicInfoFromInstrumentation {
            input_id: Some(input),
            saturated_functions: if n == 255 {
                HashMap::from([(1, HashSet::from([1]))])
            } else {
                HashMap::new()
            },
            jumps_within_api_execution: HashMap::from([(
                1,
                HashMap::from([(
                    1,
                    DynamicJumpInfo {
                        jump_id: 1,
                        jump_true_count: n,
                        count_saturated: n == 255,
                        ..Default::default()
                    },
                )]),
            )]),
            funcs_within_api_execution: HashMap::from([(1, HashMap::from([(1, n)]))]),
            ..Default::default()
        };
        dynamic.update_from_dynamic_info(raw, &s, &identity, &identity, driver);
        dynamic = serde_json::from_slice(&serde_json::to_vec(&dynamic)?)?;
    }
    let branch = &dynamic.branch_frequencies[&1];
    assert_eq!(branch.execution_count, 1500);
    assert_eq!(branch.observed_arm_counts[&1], 1500);
    assert_eq!(branch.distinct_input_count, 2);
    assert_eq!(branch.distinct_driver_count, 2);
    assert!(branch.count_saturated);
    assert!(branch
        .representative_input_id
        .as_ref()
        .unwrap()
        .starts_with("fnv1a64-"));
    assert!(!serde_json::to_string(branch)?.contains("/tmp"));
    assert_eq!(dynamic.function_frequencies[&1].execution_count, 1500);
    assert!(dynamic.function_frequencies[&1].count_saturated);
    let traces = &dynamic.traces_for_function[&1].inner_map;
    assert_eq!(traces.len(), 1);
    assert_eq!(traces.keys().next().unwrap()[0].jump_true_count, 1);
    let legacy: DynamicInfoForAnalysis =
        serde_json::from_value(serde_json::json!({"traces_for_function":{}}))?;
    assert!(legacy.branch_frequencies.is_empty());
    Ok(())
}

#[test]
fn operands_merge_bounded_sets_and_interpret_signed_width_without_guessing() {
    let mut summary = OperandSummary::default();
    for i in 0..32 {
        summary.merge(&OperandSummary {
            kind: "integer".into(),
            execution_count: 1,
            values: HashMap::from([(i, 1)]),
            raw_min: Some(i),
            raw_max: Some(i),
            bitmask_or: Some(i),
            bitmask_and: Some(i),
            ..Default::default()
        });
    }
    assert_eq!(summary.values.len(), 16);
    assert_eq!(summary.dropped_value_count, 16);
    assert_eq!(summary.raw_min, Some(0));
    assert_eq!(summary.raw_max, Some(31));
    assert_eq!(summary.bitmask_or, Some(31));
    assert_eq!(summary.bitmask_and, Some(0));
    let mut jump = InstrumentedJump::default();
    jump.branch_metadata.predicate = "slt".into();
    jump.branch_metadata.operands = vec![BranchOperand {
        bitwidth: 8,
        ..Default::default()
    }];
    summary.raw_min = Some(0);
    summary.raw_max = Some(255);
    summary.signed_min = Some(-128);
    summary.signed_max = Some(127);
    summary.interpret(&jump, 0);
    assert_eq!(summary.min.as_deref(), Some("-128"));
    assert_eq!(summary.max.as_deref(), Some("127"));
    jump.branch_metadata.predicate = "eq".into();
    summary.min = None;
    summary.max = None;
    summary.interpret(&jump, 0);
    assert_eq!(summary.signed, None);
    assert_eq!(summary.min, None);
}

#[test]
fn compact_reader_matches_full_legacy_scan_and_uses_bounded_io() -> eyre::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    struct CountRead {
        file: std::fs::File,
        bytes: usize,
    }
    impl Read for CountRead {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = self.file.read(b)?;
            self.bytes += n;
            Ok(n)
        }
    }
    impl Seek for CountRead {
        fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
            self.file.seek(p)
        }
    }
    const SWITCH_END: usize = SHM_SIZE + 64 + 65536 * 48;
    const DIRTY_BYTES: usize = 8192;
    let mut file = tempfile::tempfile()?;
    let end = SWITCH_END + 64 + DIRTY_BYTES + 4096 * 368;
    file.set_len(end as u64)?;
    let branch = MAX_JUMPS_SIZE * 2 + 17 * 2 + 1;
    let function = MAX_API_SIZE * MAX_JUMPS_SIZE * 2 + MAX_FUNCS_SIZE + 23;
    for (offset, n) in [(branch, 255), (function, 9)] {
        file.seek(SeekFrom::Start(offset as u64))?;
        file.write_all(&[n])?;
    }
    let mut header = [0; 64];
    header[..8].copy_from_slice(b"AGSW0001");
    for (offset, n) in [(8, 1u32), (12, 48), (16, 65536)] {
        header[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
    }
    file.seek(SeekFrom::Start(SHM_SIZE as u64))?;
    file.write_all(&header)?;
    header = [0; 64];
    header[..8].copy_from_slice(b"AGEX0001");
    for (offset, n) in [
        (8, 1u32),
        (12, 4096),
        (16, 8192),
        (20, 4096),
        (24, 368),
        (28, 1),
    ] {
        header[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
    }
    file.seek(SeekFrom::Start(SWITCH_END as u64))?;
    file.write_all(&header)?;
    let mut index = [0; 8192];
    for offset in [branch, function] {
        let page = offset / 4096;
        index[page / 8] |= 1 << (page % 8);
    }
    file.write_all(&index)?;
    let mut reader = CountRead { file, bytes: 0 };
    let compact = super::shm_reader::read(&mut reader)?;
    assert!(
        reader.bytes < 4 * 1024 * 1024,
        "read {} bytes",
        reader.bytes
    );
    assert!(compact.jumps_within_api_execution[&1][&17].count_saturated);
    assert_eq!(compact.funcs_within_api_execution[&1][&23], 9);
    // A switch-only extension retains the full bitmap fallback too.
    reader.file.set_len(SWITCH_END as u64)?;
    reader.bytes = 0;
    let switch_legacy = super::shm_reader::read(&mut reader)?;
    assert_eq!(
        compact.jumps_within_api_execution,
        switch_legacy.jumps_within_api_execution
    );
    assert!(reader.bytes >= SHM_SIZE);
    reader.file.set_len(SHM_SIZE as u64)?;
    reader.bytes = 0;
    let legacy = super::shm_reader::read(&mut reader)?;
    assert_eq!(
        compact.jumps_within_api_execution,
        legacy.jumps_within_api_execution
    );
    assert_eq!(legacy.switch_measurement_complete, None);
    assert_eq!(legacy.operand_measurement_complete, None);
    assert!(reader.bytes >= SHM_SIZE);
    reader.file.set_len((SWITCH_END + 1) as u64)?;
    assert!(super::shm_reader::read(&mut reader).is_err());
    Ok(())
}

#[test]
fn operand_reader_redacts_pointer_storage_and_classifies_float() -> eyre::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    const START: usize = SHM_SIZE + 64 + 65536 * 48;
    let mut file = tempfile::NamedTempFile::new()?;
    file.as_file()
        .set_len((START + 64 + 8192 + 4096 * 368) as u64)?;
    let mut header = [0; 64];
    header[..8].copy_from_slice(b"AGSW0001");
    for (offset, n) in [(8, 1u32), (12, 48), (16, 65536)] {
        header[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
    }
    file.seek(SeekFrom::Start(SHM_SIZE as u64))?;
    file.write_all(&header)?;
    header = [0; 64];
    header[..8].copy_from_slice(b"AGEX0001");
    for (offset, n) in [
        (8, 1u32),
        (12, 4096),
        (16, 8192),
        (20, 4096),
        (24, 368),
        (28, 3),
    ] {
        header[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
    }
    file.seek(SeekFrom::Start(START as u64))?;
    file.write_all(&header)?;
    for (slot, kind) in [(0, 2u32), (1, 3)] {
        let mut r = [0; 368];
        for (offset, n) in [(0, 1u32), (4, 17), (8, slot), (12, kind)] {
            r[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
        }
        for (offset, n) in [
            (16, 2u64),
            (24, 3),
            (32, 4),
            (40, 5),
            (48, 6),
            (96, 0xdeadbeefcafebabe),
            (104, 999),
            (360, 15),
        ] {
            r[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
        }
        file.seek(SeekFrom::Start(
            (START + 64 + 8192 + slot as usize * 368) as u64,
        ))?;
        file.write_all(&r)?;
    }
    let raw = MyInstrumentationMonitor::try_read_dynamic_info_from_file(file.path())?;
    let operands = &raw.jumps_within_api_execution[&1][&17].operand_summaries;
    assert_eq!(
        (operands[&0].null_count, operands[&0].non_null_count),
        (2, 3)
    );
    assert_eq!(
        (
            operands[&1].finite_count,
            operands[&1].nan_count,
            operands[&1].inf_count
        ),
        (4, 5, 6)
    );
    assert!(operands[&0].values.is_empty());
    assert!(operands[&0].raw_min.is_none());
    assert!(!serde_json::to_string(&raw)?.contains("16045690984503098046"));
    assert_eq!(raw.operand_measurement_complete, Some(true));
    Ok(())
}

#[test]
fn batch3_runtime_operand_reader_roundtrip_with_api_resolution() -> eyre::Result<()> {
    use std::process::Command;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let llvm = std::env::var_os("AGENTGEN_TEST_LLVM_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                .join("llvm/llvm-17/release/INSTALL/bin")
        });
    let runtime = std::env::var_os("INSTRUMENTATION_RUNTIME_LIB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("../llm_solver/target/release/libinstrument_runtime.so"));
    if !llvm.join("clang").exists() || !runtime.exists() {
        eprintln!("SKIP runtime e2e: LLVM/runtime unavailable");
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("fixture.c");
    let binary = dir.path().join("fixture");
    let shm = dir.path().join("shm");
    std::fs::write(
        &source,
        r#"
#include <stdint.h>
extern void __my_instr_api_enter(uint64_t);
extern void __my_instr_api_exit(uint64_t);
extern void __my_instr_function_enter(int64_t);
extern void __my_instr_switch_arm_v1(int64_t,uint32_t,uint32_t,uint64_t);
extern void __my_instr_icmp_operand(int64_t,int64_t,int64_t,int64_t,int64_t,int64_t,int64_t,int8_t);
extern void __my_instr_fcmp_operand(int64_t,int64_t,int64_t,double,double,int64_t,int64_t,int8_t);
int main(void) {
    __my_instr_api_enter(1);
    for (int i=-20; i<20; i++) {
        __my_instr_function_enter(1);
        __my_instr_switch_arm_v1(5,0,32,(uint32_t)i);
        __my_instr_icmp_operand(1,53,40,(uint32_t)i,0,13LL|(32LL<<32),13LL|(32LL<<32),i<0);
    }
    __my_instr_icmp_operand(2,53,32,0,0x123456789abcdefLL,15,15,1);
    __my_instr_fcmp_operand(3,54,1,__builtin_nan(""),__builtin_inf(),3,3,1);
    __my_instr_fcmp_operand(3,54,1,0.25,0.5,3,3,1);
    __my_instr_icmp_operand(4,28,-1,1,0,13,13,1);
    __my_instr_api_exit(1);
    return 0;
}
"#,
    )?;
    let compile = Command::new(llvm.join("clang"))
        .env("ENABLE_MY_INSTRUMENTATION", "false")
        .arg(&source)
        .arg(&runtime)
        .arg("-o")
        .arg(&binary)
        .output()?;
    eyre::ensure!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let output = Command::new(&binary)
        .env("MY_DYNAMIC_INFO_FILE", &shm)
        .env("MY_OPERAND_SUMMARIES", "1")
        .output()?;
    eyre::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut raw = MyInstrumentationMonitor::try_read_dynamic_info_from_file(&shm)?;
    raw.input_id = Some(input_content_id(b"bytes"));
    let raw = raw.resolve_api_slots(&[1])?;
    assert_eq!(raw.input_id, Some(input_content_id(b"bytes")));
    assert_eq!(raw.operand_measurement_complete, Some(true));
    let jumps = &raw.jumps_within_api_execution[&1];
    assert!(jumps[&4].operand_summaries.is_empty());
    let distribution = &jumps[&5].switch_operand_distribution;
    assert_eq!(distribution.len(), 16);
    assert!(distribution.values().all(|n| *n == 1));
    assert_eq!(jumps[&5].switch_operand_distribution_dropped_count, 24);
    assert_eq!(jumps[&5].switch_arm_counts[&0], 40);
    let ints = &jumps[&1].operand_summaries[&0];
    assert_eq!(ints.values.len(), 16);
    assert_eq!(ints.dropped_value_count, 24);
    assert_eq!((ints.signed_min, ints.signed_max), (Some(-20), Some(19)));
    assert_eq!(jumps[&2].operand_summaries[&0].null_count, 1);
    assert_eq!(jumps[&2].operand_summaries[&1].non_null_count, 1);
    assert_eq!(jumps[&3].operand_summaries[&0].nan_count, 1);
    assert_eq!(jumps[&3].operand_summaries[&1].inf_count, 1);
    let mut s = StaticInfoFromInstrumentation::default();
    s.jumps = (0..=5)
        .map(|jump_id| InstrumentedJump {
            jump_id,
            func_index: 1,
            ..Default::default()
        })
        .collect();
    s.jumps[1].branch_metadata.predicate = "slt".into();
    s.jumps[1].branch_metadata.operands = vec![
        BranchOperand {
            bitwidth: 32,
            ..Default::default()
        };
        2
    ];
    let ids = (0..=5).map(|i| (i, i)).collect();
    let mut aggregate = DynamicInfoForAnalysis::default();
    aggregate.update_from_dynamic_info(raw, &s, &ids, &ids, 7);
    assert_eq!(aggregate.branch_frequencies[&1].execution_count, 40);
    assert_eq!(aggregate.branch_frequencies[&1].distinct_input_count, 1);
    assert_eq!(aggregate.function_frequencies[&1].execution_count, 40);
    assert_eq!(aggregate.switch_operand_distributions[&5].len(), 16);
    assert_eq!(aggregate.switch_operand_distribution_dropped_counts[&5], 24);
    assert_eq!(
        aggregate.operand_summaries[&1][&0].min.as_deref(),
        Some("-20")
    );
    assert_eq!(
        aggregate.operand_summaries[&1][&0].max.as_deref(),
        Some("19")
    );
    // The same callback sequence with the optional extension off still reads.
    let disabled = dir.path().join("disabled");
    assert!(Command::new(&binary)
        .env("MY_DYNAMIC_INFO_FILE", &disabled)
        .env("MY_OPERAND_SUMMARIES", "0")
        .status()?
        .success());
    let disabled = MyInstrumentationMonitor::try_read_dynamic_info_from_file(&disabled)?;
    assert_eq!(disabled.operand_measurement_complete, None);
    assert!(
        disabled.jumps_within_api_execution[&1][&5]
            .switch_operand_distribution
            .is_empty(),
        "v1 last default operand is not a distribution"
    );
    assert!(disabled
        .jumps_within_api_execution
        .values()
        .flat_map(|j| j.values())
        .all(|j| j.operand_summaries.is_empty()));
    Ok(())
}

#[test]
fn calibration_and_api_merges_preserve_provenance_without_false_counter_saturation() {
    let mut raw = DynamicInfoFromInstrumentation {
        input_id: Some(input_content_id(b"same")),
        ..Default::default()
    };
    for (api, n) in [(1, 200), (2, 55)] {
        raw.jumps_within_api_execution.insert(
            api,
            HashMap::from([(
                9,
                DynamicJumpInfo {
                    jump_id: 9,
                    jump_true_count: n,
                    ..Default::default()
                },
            )]),
        );
        raw.funcs_within_api_execution
            .insert(api, HashMap::from([(5, n)]));
    }
    let raw = raw.resolve_api_slots(&[5, 5]).unwrap();
    assert_eq!(raw.jumps_within_api_execution[&5][&9].jump_true_count, 255);
    assert!(!raw.jumps_within_api_execution[&5][&9].count_saturated);
    let mut s = StaticInfoFromInstrumentation::default();
    s.jumps = vec![InstrumentedJump::default(); 4];
    s.jumps[3] = InstrumentedJump {
        jump_id: 3,
        func_index: 8,
        ..Default::default()
    };
    let mut aggregate = DynamicInfoForAnalysis::default();
    aggregate.update_from_dynamic_info(
        raw,
        &s,
        &HashMap::from([(5, 8)]),
        &HashMap::from([(9, 3)]),
        7,
    );
    assert_eq!(aggregate.branch_frequencies[&3].execution_count, 255);
    assert!(!aggregate.branch_frequencies[&3].count_saturated);
    assert!(!aggregate.function_frequencies[&8].count_saturated);
    assert_eq!(aggregate.branch_frequencies[&3].distinct_input_count, 1);
}
