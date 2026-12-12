#[test]
fn batch4_origin_and_call_tables_are_additive_and_candidates_are_not_coverage() {
    let mut info = fixture();
    let old = serde_json::to_value(&info).unwrap();
    let mut legacy = old.clone();
    legacy.as_object_mut().unwrap().remove("IndirectCalls");
    legacy.as_object_mut().unwrap().remove("CallSites");
    let legacy: StaticInfoFromInstrumentation = serde_json::from_value(legacy).unwrap();
    assert!(legacy.indirect_calls.is_empty() && legacy.call_sites.is_empty());
    assert!(legacy.jumps[1].branch_metadata.operand_origins.is_empty());
    let origin: OperandOrigin = serde_json::from_value(serde_json::json!({
        "kind":"ArgumentField", "arg_index":0,"arg_name":"s","field_name":"level","offset":4,
        "confidence":"local_hint", "uncertainty_reason":"aliasing not analyzed", "type":"i32"
    }))
    .unwrap();
    info.jumps[1]
        .branch_metadata
        .operand_origins
        .push(origin.clone());
    info.indirect_calls = serde_json::from_value(serde_json::json!([{
        "callsite_id":1,"caller_func_index":1,"has_unknown_candidates":true,
        "candidates":[{"function_name":"inline_helper", "func_index":2,"edge_kind":"ConstantTableCandidate"},
                      {"function_name":"inline_helper", "func_index":3,"edge_kind":"CallbackAssignmentCandidate"}]
    }])).unwrap();
    let roundtrip: StaticInfoFromInstrumentation =
        serde_json::from_value(serde_json::to_value(&info).unwrap()).unwrap();
    assert_eq!(
        roundtrip.jumps[1].branch_metadata.operand_origins[0],
        origin
    );
    assert_eq!(roundtrip.indirect_calls, info.indirect_calls);
    assert!(!info.get_callees_ids(1).contains(&2));
    assert!(!DynamicInfoForAnalysis::default().is_function_covered(2));
    let view = crate::agentgen::analysis::query_call_context_in_memory(
        &info,
        Some(&DynamicInfoForAnalysis::default()),
        Some(1),
        None,
        10,
    )
    .unwrap();
    assert_eq!(
        view.indirect_calls[0]["candidates"][0]["edge_kind"],
        "ConstantTableCandidate"
    );
    assert_eq!(
        view.indirect_calls[0]["candidates"][0]["function_observed"],
        false
    );
    assert!(view.indirect_calls[0]["callsite_dynamically_confirmed"].is_null());
    assert!(view.dynamically_observed_relations.is_empty());
}

#[test]
fn batch4_same_line_duplicate_fingerprints_calibrate_after_reordering() {
    for count in [19, 18, 24] {
        let mut global = fixture();
        global.jumps.truncate(1);
        for i in 1..=count {
            global.jumps.push(InstrumentedJump {
                func_index: 1,
                jump_id: i,
                line: 42,
                col: 7,
                jump_type: "br".into(),
                branch_metadata: BranchMetadata {
                    condition_kind: "icmp".into(),
                    predicate: "eq".into(),
                    jump_fingerprint: format!("structural-{i}"),
                    ..Default::default()
                },
                ..Default::default()
            });
        }
        let mut local = global.clone();
        local.jumps[1..].reverse();
        for (id, jump) in local.jumps.iter_mut().enumerate() {
            jump.jump_id = id;
        }
        global.validate_calibration_compatibility(&local).unwrap();
        let (funcs, jumps) = global.calibrate_and_update_from(&local);
        assert_eq!(funcs[&1], 1);
        for i in 1..=count {
            assert_eq!(jumps[&i], count + 1 - i);
        }
        assert_eq!(global.jumps.len(), count + 1);
        let (_, again) = global.calibrate_and_update_from(&local);
        assert_eq!(jumps, again);
    }
}

#[test]
fn batch4_legacy_predicates_match_but_ambiguous_duplicates_stay_independent() {
    let mut global = fixture();
    global.jumps.push(global.jumps[1].clone());
    global.jumps[2].jump_id = 2;
    let mut local = global.clone();
    let (_, ambiguous) = global.calibrate_and_update_from(&local);
    assert_ne!(ambiguous[&1], 1);
    assert_ne!(ambiguous[&2], 2);
    assert_ne!(ambiguous[&1], ambiguous[&2]);
    // A predicate and constant can disambiguate older structured metadata.
    global = local.clone();
    for (i, j) in global.jumps.iter_mut().enumerate().skip(1) {
        j.branch_metadata.condition_kind = "icmp".into();
        j.branch_metadata.predicate = "eq".into();
        j.branch_metadata.operands = vec![BranchOperand {
            operand_type: "i32".into(),
            constant_bits: Some(format!("0x{i:08x}")),
            ..Default::default()
        }];
    }
    local = global.clone();
    local.jumps.swap(1, 2);
    local.jumps[1].jump_id = 1;
    local.jumps[2].jump_id = 2;
    let (_, precise) = global.calibrate_and_update_from(&local);
    assert_eq!((precise[&1], precise[&2]), (2, 1));
}

#[test]
fn batch4_callsite_candidates_and_control_dependencies_remap_with_their_build() {
    let mut local = fixture();
    local.build_id = "other-build".into();
    local.call_sites = serde_json::from_value(serde_json::json!([{
        "callsite_id":1, "caller_func_index":1,"indirect_callsite_id":1,"block_id":9,
        "control_dependencies":[{"jump_id":1,"arm_id":1,"control_block_id":3}]
    }]))
    .unwrap();
    local.indirect_calls = serde_json::from_value(serde_json::json!([{
        "callsite_id":1,"caller_func_index":1,"has_unknown_candidates":true,
        "candidates":[{"function_name":"inline_helper","func_index":3,"edge_kind":"CallbackAssignmentCandidate"}]
    }])).unwrap();
    let mut global = fixture();
    global.funcs.swap(2, 3);
    for (id, f) in global.funcs.iter_mut().enumerate() {
        f.func_index = id;
    }
    global.call_graph.get_mut(&1).unwrap().remove(&3);
    global
        .call_graph
        .entry(1)
        .or_default()
        .insert(2, local.call_graph[&1][&3].clone());
    let (funcs, jumps) = global.calibrate_and_update_from(&local);
    assert_eq!(funcs[&3], 2);
    let site = &global.call_sites[0];
    assert_eq!(site.control_dependencies[0].jump_id, Some(jumps[&1]));
    assert_eq!(global.indirect_calls[0].candidates[0].func_index, Some(2));
    assert_eq!(
        global.indirect_calls[0].callsite_id,
        site.indirect_callsite_id.unwrap()
    );
    assert_eq!(site.build_id, "other-build");
    global.calibrate_and_update_from(&local);
    assert_eq!(
        (global.call_sites.len(), global.indirect_calls.len()),
        (1, 1)
    );
}

#[test]
fn batch4_same_build_identity_is_stable_even_for_ambiguous_shapes() {
    let mut local = fixture();
    local.build_id = "known-binary".into();
    local.jumps.push(local.jumps[1].clone());
    local.jumps[2].jump_id = 2;
    let mut global = local.clone();
    let (_, first) = global.calibrate_and_update_from(&local);
    assert_eq!((first[&1], first[&2]), (1, 2));
    let (_, second) = global.calibrate_and_update_from(&local);
    assert_eq!(first, second);
    assert_eq!(global.jumps.len(), 3);
    local.build_id = "different-binary".into();
    let (_, different) = global.calibrate_and_update_from(&local);
    assert!(different[&1] >= 3 && different[&2] >= 3);
    assert!(global.jumps[different[&1]].calibration_reason.is_some());
}

#[test]
fn batch4_analysis_only_minor_versions_preserve_protocol_compatibility() {
    let mut old = fixture();
    old.schema_version = 1;
    old.runtime_abi_version = 1;
    old.pass_version = "1.1.0".into();
    old.llvm_version = "17.0.6".into();
    old.build_id = "old".into();
    old.capabilities = [
        "function_hits",
        "branch_directions",
        "api_slots",
        "invoke_apis",
        "ir_condition",
        "structured_branches",
        "switch_arms_v1",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut new = old.clone();
    new.pass_version = "1.2.0".into();
    new.build_id = "new".into();
    new.capabilities.extend(
        [
            "operand_origins",
            "indirect_calls",
            "call_sites",
            "jump_fingerprints",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    old.validate_protocol_compatibility(&new).unwrap();
    new.validate_protocol_compatibility(&old).unwrap();
    new.runtime_abi_version = 99;
    assert!(old.validate_protocol_compatibility(&new).is_err());
}
