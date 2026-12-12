use std::{
    collections::{HashMap, HashSet},
    io::{BufReader, Cursor},
    os::unix::fs::PermissionsExt,
};

use eyre::{eyre, Result};
use prompt_fuzz::{
    agentgen::{
        analysis::{
            build_nearest_path_context, query_call_context_in_memory, rank_bottleneck_candidates,
        },
        mcp::{serve_stdio_loop, McpToolBackend},
        verify::DriverVerificationReport,
    },
    dynamic_analysis_helper::{
        BottleneckFunction, ConditionalJump, DynamicInfoForAnalysis, InstrumentedFunction,
        InstrumentedJump, JumpSetMappingToDriver, StaticInfoFromInstrumentation,
    },
    execution::logger::ProgramError,
    request::opencode::{
        build_opencode_config_json, extract_json_payload, parse_opencode_events, run_opencode,
        OpenCodeOptions, PermissionMode,
    },
};
use serde_json::{json, Value};

#[test]
fn coverage_summary_excludes_instrumentation_zero_slot() {
    use prompt_fuzz::agentgen::analysis::LoadedTargetState;
    use prompt_fuzz::dynamic_analysis_helper::MyInstrumentationMonitor;
    let root = tempfile::tempdir().unwrap();
    let monitor: MyInstrumentationMonitor = serde_json::from_value(json!({
        "project_name": "fixture", "misc_dir": root.path(), "shm_tmp_dir": root.path(),
        "static_info": {"APIs": [1], "CallGraph": {}, "Jumps": [],
            "Funcs": [{}, {"name": "api", "signature": "void api()", "returnType": "void",
                "parameters": [], "start_line": 1, "start_scope_line": 1, "end_line": 1,
                "file_path": "fixture.c", "func_index": 1}]},
        "dynamic_info": {"traces_for_function": {"1": {"inner_map": {"[]": [[0, 1]]}}}}
    }))
    .unwrap();
    let state = LoadedTargetState {
        deopt: Default::default(),
        misc_dir: root.path().into(),
        monitor: Some(monitor),
        bottlenecks: vec![],
        observer: None,
    };
    let summary = state.coverage_summary();
    assert_eq!(summary.instrumented_functions_total, 1);
    assert_eq!(summary.instrumented_functions_covered, 1);
}

fn make_sample_static_and_bottlenecks(
    src_file: &str,
) -> (
    StaticInfoFromInstrumentation,
    DynamicInfoForAnalysis,
    Vec<BottleneckFunction>,
) {
    let mut static_info = StaticInfoFromInstrumentation::default();
    static_info.funcs = vec![
        InstrumentedFunction {
            name: "LLVMFuzzerTestOneInput".to_string(),
            signature: "int LLVMFuzzerTestOneInput(const uint8_t *, size_t)".to_string(),
            return_type: "int".to_string(),
            parameters: vec!["const uint8_t *".to_string(), "size_t".to_string()],
            start_line: 1,
            start_scope_line: 1,
            end_line: 10,
            file_path: src_file.to_string(),
            func_index: 0,
        },
        InstrumentedFunction {
            name: "av1_fwd_txfm".to_string(),
            signature: "void av1_fwd_txfm(TxfmParam *)".to_string(),
            return_type: "void".to_string(),
            parameters: vec!["TxfmParam *".to_string()],
            start_line: 1,
            start_scope_line: 1,
            end_line: 5,
            file_path: src_file.to_string(),
            func_index: 1,
        },
        InstrumentedFunction {
            name: "av1_highbd_fwd_txfm".to_string(),
            signature: "void av1_highbd_fwd_txfm(TxfmParam *)".to_string(),
            return_type: "void".to_string(),
            parameters: vec!["TxfmParam *".to_string()],
            start_line: 6,
            start_scope_line: 6,
            end_line: 10,
            file_path: src_file.to_string(),
            func_index: 2,
        },
    ];
    if let Some(parent) = std::path::Path::new(src_file).parent() {
        static_info.source_scope.source_roots.push(parent.into());
    }
    static_info.jumps = vec![
        InstrumentedJump {
            col: 5,
            func_index: 1,
            jump_id: 0,
            line: 2,
            jump_type: "if".to_string(),
            ..Default::default()
        },
        InstrumentedJump {
            col: 5,
            func_index: 1,
            jump_id: 1,
            line: 3,
            jump_type: "if".to_string(),
            ..Default::default()
        },
    ];
    let mut call_edges: HashMap<usize, HashMap<usize, HashSet<Vec<ConditionalJump>>>> =
        HashMap::new();
    call_edges.insert(0, HashMap::from([(1, HashSet::new())]));
    call_edges.insert(1, HashMap::from([(2, HashSet::new())]));
    static_info.call_graph = call_edges;

    let mut dyn_info = DynamicInfoForAnalysis::default();
    dyn_info
        .traces_for_function
        .insert(0, JumpSetMappingToDriver::default());
    dyn_info
        .traces_for_function
        .insert(1, JumpSetMappingToDriver::default());

    let b1 = BottleneckFunction {
        branch_value: Default::default(),
        function: static_info.funcs[2].clone(),
        most_relevant_driver_id: 7,
        most_relevant_api_id: 0,
        most_relevant_caller_id: 1,
        most_relevant_path: vec![
            ConditionalJump {
                arm_id: None,
                jump_id: 0,
                jump_direction: 1,
                jump_type: "if".to_string(),
            },
            ConditionalJump {
                arm_id: None,
                jump_id: 1,
                jump_direction: 0,
                jump_type: "if".to_string(),
            },
        ],
        number_of_uncover_jumps_along_the_path: 1,
        number_of_lines_this_func_will_increase: 120,
        thought_of_cover_it: Some("Set bit depth to 10 or 12".to_string()),
        distance_to_main_entry: 2,
        path_from_main_entry: Some(vec![
            "LLVMFuzzerTestOneInput".to_string(),
            "av1_fwd_txfm".to_string(),
            "av1_highbd_fwd_txfm".to_string(),
        ]),
        function_source_code: None,
    };

    let mut b2 = b1.clone();
    b2.distance_to_main_entry = 1;
    b2.number_of_uncover_jumps_along_the_path = 2;
    b2.number_of_lines_this_func_will_increase = 50;

    let mut b3 = b1.clone();
    b3.distance_to_main_entry = 2;
    b3.number_of_uncover_jumps_along_the_path = 1;
    b3.number_of_lines_this_func_will_increase = 300;

    (static_info, dyn_info, vec![b1, b2, b3])
}

#[test]
fn test_opencode_config_permissions_and_mcp() {
    let tf = OpenCodeOptions::tool_free("tf-agent", "sys");
    let cfg = build_opencode_config_json(&tf);
    assert_eq!(cfg["agent"]["tf-agent"]["permission"]["*"], "deny");
    assert!(cfg.get("mcp").is_none());

    let mut ag = OpenCodeOptions::agentic_readonly(
        "ag-agent",
        "desc",
        "sys",
        None,
        Some(vec!["/bin/agentgen_tool".into(), "mcp".into()]),
    );
    ag.permission_mode = PermissionMode::ReadOnlyWithMcp;
    let cfg = build_opencode_config_json(&ag);
    assert_eq!(cfg["agent"]["ag-agent"]["permission"]["*"], "deny");
    assert_eq!(cfg["agent"]["ag-agent"]["permission"]["read"], "allow");
    assert_eq!(
        cfg["agent"]["ag-agent"]["permission"]["agentgen_*"],
        "allow"
    );
    assert_eq!(cfg["mcp"]["agentgen"]["type"], "local");
    assert_eq!(cfg["mcp"]["agentgen"]["command"][0], "/bin/agentgen_tool");
}

#[test]
fn test_parse_opencode_events_success_and_guards() {
    let stdout = r#"{"type":"step_start","sessionID":"ses_123"}
{"type":"tool_use","sessionID":"ses_123","part":{"tool":"agentgen_find_nearest_path"}}
{"type":"text","sessionID":"ses_123","part":{"text":"{\"driver\":\"int main(){}\",\"thought\":\"ok\"}"}}
{"type":"step_finish","sessionID":"ses_123","part":{"reason":"stop","tokens":{"input":420,"output":88}}}
"#;

    let parsed = parse_opencode_events(stdout, false).expect("agentic parse should succeed");
    assert_eq!(parsed.session_id.as_deref(), Some("ses_123"));
    assert_eq!(parsed.tool_calls, vec!["agentgen_find_nearest_path"]);
    assert_eq!(parsed.input_tokens, 420);
    assert_eq!(parsed.output_tokens, 88);
    assert!(parsed.text.contains("\"driver\""));

    // Tool-free mode must reject tool_use events.
    let err = parse_opencode_events(stdout, true).unwrap_err();
    assert!(err.to_string().contains("Unexpected tool call"));

    // Error events must fail cleanly.
    let err_stdout = r#"{"type":"error","error":"provider unavailable"}"#;
    let err = parse_opencode_events(err_stdout, false).unwrap_err();
    assert!(err.to_string().contains("error event"));
}

#[test]
fn test_extract_json_payload_variants() {
    assert_eq!(
        extract_json_payload(r#"{"is_easy": true, "thought": "simple"}"#).as_deref(),
        Some(r#"{"is_easy": true, "thought": "simple"}"#)
    );
    let fenced = "Here is the revised driver:\n```json\n{\"driver\": \"extern \\\"C\\\" int f() { return 0; }\", \"thought\": \"updated bd\"}\n```\n";
    let extracted = extract_json_payload(fenced).expect("fenced json");
    let v: Value = serde_json::from_str(&extracted).unwrap();
    assert_eq!(v["thought"], "updated bd");

    let prose = "Analysis complete. Final output: {\"driver\": \"int x = 1;\", \"thought\": \"nested {braces}\"} Done.";
    let extracted = extract_json_payload(prose).expect("embedded json");
    let v: Value = serde_json::from_str(&extracted).unwrap();
    assert_eq!(v["thought"], "nested {braces}");
}

#[tokio::test]
async fn test_run_opencode_with_mock_binary() {
    let dir = tempfile::tempdir().unwrap();
    let mock_bin = dir.path().join("mock-opencode.sh");
    let script = r#"#!/usr/bin/env bash
set -euo pipefail
if [[ -z "${OPENCODE_CONFIG_CONTENT:-}" ]]; then
  echo "missing config" >&2
  exit 2
fi
echo '{"type":"step_start","sessionID":"ses_mock"}'
echo '{"type":"text","sessionID":"ses_mock","part":{"text":"{\"status\":\"ok\"}"}}'
echo '{"type":"step_finish","sessionID":"ses_mock","part":{"reason":"stop","tokens":{"input":12,"output":5}}}'
"#;
    std::fs::write(&mock_bin, script).unwrap();
    let mut perms = std::fs::metadata(&mock_bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&mock_bin, perms).unwrap();

    let mut opts = OpenCodeOptions::tool_free("agentgen-test", "system prompt");
    opts.executable = mock_bin.to_string_lossy().to_string();
    opts.model = Some("test/model".to_string());

    let resp = run_opencode(&opts, "hello").await.unwrap();
    assert_eq!(resp.text, r#"{"status":"ok"}"#);
    assert_eq!(resp.session_id.as_deref(), Some("ses_mock"));
    assert_eq!(resp.input_tokens, 12);
    assert_eq!(resp.output_tokens, 5);
}

#[test]
fn test_path_aware_ranking_and_nearest_path() {
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("txfm.cc");
    std::fs::write(
        &src_path,
        "void av1_fwd_txfm(TxfmParam *p) {\n  if (p->enable) {\n    if (p->bd == 8)\n      lowbd(p);\n    else av1_highbd_fwd_txfm(p);\n  }\n}\n",
    )
    .unwrap();
    let driver_path = dir.path().join("driver_7.cc");
    std::fs::write(
        &driver_path,
        "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { return 0; }\n",
    )
    .unwrap();

    let (static_info, dyn_info, bottlenecks) =
        make_sample_static_and_bottlenecks(&src_path.to_string_lossy());

    // Tiered ranking: dist ASC (b2 has dist=1), then remaining ASC, then gain DESC (b3 gain=300 > b1 gain=120)
    let ranked = rank_bottleneck_candidates(&bottlenecks, &static_info, None, 10);
    assert_eq!(ranked.len(), 3);
    assert_eq!(ranked[0].entry_distance, 1);
    assert_eq!(ranked[1].coverage_gain_lines, 300);
    assert_eq!(ranked[2].coverage_gain_lines, 120);

    let mut stale = bottlenecks[0].clone();
    stale.number_of_uncover_jumps_along_the_path = 0;
    assert!(rank_bottleneck_candidates(&[stale], &static_info, None, 10).is_empty());

    // Filter by max_remaining_jumps=1 excludes b2 (remaining=2)
    let filtered = rank_bottleneck_candidates(&bottlenecks, &static_info, Some(1), 10);
    assert_eq!(filtered.len(), 2);
    assert_eq!(filtered[0].coverage_gain_lines, 300);

    // FindNearestPath extracts matched prefix = 1, remaining = 1, and exact uncovered line
    let ctx = build_nearest_path_context(&bottlenecks[0], &static_info, Some(driver_path), None);
    assert_eq!(ctx.matched_prefix_jumps, 1);
    assert_eq!(ctx.total_path_jumps, 2);
    assert_eq!(ctx.remaining_jumps, 1);
    assert_eq!(ctx.uncovered_branch_conditions.len(), 1);
    assert_eq!(
        ctx.uncovered_branch_conditions[0].required_direction,
        "false"
    );
    assert!(ctx.uncovered_branch_conditions[0]
        .source_line
        .contains("p->bd == 8"));
    assert!(ctx
        .reference_driver_code
        .as_deref()
        .unwrap()
        .contains("LLVMFuzzerTestOneInput"));

    // Call context lookup
    let call_ctx = query_call_context_in_memory(
        &static_info,
        Some(&dyn_info),
        None,
        Some("av1_fwd_txfm"),
        10,
    )
    .unwrap();
    assert!(call_ctx.function.covered);
    assert_eq!(call_ctx.callers.len(), 1);
    assert_eq!(call_ctx.callers[0].name, "LLVMFuzzerTestOneInput");
    assert_eq!(call_ctx.callees.len(), 1);
    assert_eq!(call_ctx.callees[0].name, "av1_highbd_fwd_txfm");
    assert!(!call_ctx.callees[0].covered);
}

#[test]
fn test_verification_report_stage_mapping() {
    let syn = DriverVerificationReport::from_program_error(
        &ProgramError::Syntax("expected ';'".into()),
        None,
    );
    assert!(!syn.compilable && !syn.executable && !syn.usable);
    assert_eq!(syn.stage_reached, "syntax");

    let exec = DriverVerificationReport::from_program_error(
        &ProgramError::Execute(
            "ERROR: AddressSanitizer: heap-buffer-overflow\nSUMMARY: ...".into(),
        ),
        None,
    );
    assert!(exec.compilable && !exec.executable && !exec.usable);
    assert_eq!(exec.stage_reached, "execute");
    assert!(exec.error_message.unwrap().contains("heap-buffer-overflow"));
}

struct MockMcpBackend {
    allow_verify: bool,
}

impl McpToolBackend for MockMcpBackend {
    fn allow_verify(&self) -> bool {
        self.allow_verify
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value> {
        match name {
            "get_coverage_summary" => {
                Ok(json!({"project": "demo", "observer_covered_branches": 42}))
            }
            "find_nearest_path" => Ok(json!({"query": args["query"], "remaining_jumps": 1})),
            other => Err(eyre!("unknown tool {}", other)),
        }
    }
}

#[test]
fn test_mcp_stdio_protocol_roundtrip() {
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_coverage_summary","arguments":{}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nonexistent","arguments":{}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":5,"method":"unknown/method"}"#,
        "\n",
    );

    let backend = MockMcpBackend { allow_verify: true };
    let mut output = Vec::new();
    serve_stdio_loop(BufReader::new(Cursor::new(input)), &mut output, &backend).unwrap();

    let lines: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // Notification produces no response -> 5 responses total
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "agentgen");

    assert_eq!(lines[1]["id"], 2);
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 8);
    assert!(tools.iter().any(|t| t["name"] == "get_coverage_evidence"));
    assert!(tools
        .iter()
        .any(|t| t["name"] == "get_instrumentation_status"));
    assert!(tools.iter().any(|t| t["name"] == "verify_driver_usability"));

    assert_eq!(lines[2]["id"], 3);
    assert_eq!(lines[2]["result"]["isError"], false);
    assert!(lines[2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("42"));

    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["result"]["isError"], true);

    assert_eq!(lines[4]["id"], 5);
    assert_eq!(lines[4]["error"]["code"], -32601);
}

#[test]
fn branch_conditions_distinguish_switch_cases_from_booleans() {
    let (static_info, _, mut bottlenecks) = make_sample_static_and_bottlenecks("");
    let b = &mut bottlenecks[0];
    b.most_relevant_path[1].jump_type = "switch".into();
    b.most_relevant_path[1].jump_direction = 42;
    let conditions =
        prompt_fuzz::agentgen::analysis::extract_uncovered_branch_conditions(b, &static_info);
    assert_eq!(conditions[0].required_direction, "case 42");
    b.most_relevant_path[1].jump_direction = -1;
    let conditions =
        prompt_fuzz::agentgen::analysis::extract_uncovered_branch_conditions(b, &static_info);
    assert_eq!(conditions[0].required_direction, "default");
}

#[test]
fn intraprocedural_candidates_select_exact_jump_and_keep_legacy_views_loadable() {
    use prompt_fuzz::agentgen::analysis::{BottleneckCandidateView, LoadedTargetState};
    use prompt_fuzz::dynamic_analysis_helper::{
        find_intraprocedural_branch_bottlenecks, MyInstrumentationMonitor,
    };
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("cJSON.c");
    std::fs::write(
        &source,
        (1..=40)
            .map(|line| match line {
                16 => "if (can_access_at_index(input_buffer, 4))".to_string(),
                17 => "if (buffer_at_offset(input_buffer)[0] == '\\0')".to_string(),
                _ => format!("// line {line}"),
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let mut fixture: Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json")).unwrap();
    for func in fixture["static_info"]["Funcs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .skip(1)
    {
        func["file_path"] = json!(source);
    }
    fixture["static_info"]["source_scope"]["source_roots"] = json!([root.path()]);
    let monitor: MyInstrumentationMonitor = serde_json::from_value(json!({
        "project_name": "fixture", "misc_dir": root.path(), "shm_tmp_dir": root.path(),
        "static_info": fixture["static_info"], "dynamic_info": fixture["dynamic_info"],
    }))
    .unwrap();
    let mut heap = find_intraprocedural_branch_bottlenecks(
        &monitor.static_info.lock().unwrap(),
        &monitor.dynamic_info.lock().unwrap(),
    );
    let mut bottlenecks = Vec::new();
    while let Some(b) = heap.pop_min() {
        bottlenecks.push(b);
    }
    let state = LoadedTargetState {
        deopt: Default::default(),
        misc_dir: root.path().into(),
        monitor: Some(monitor),
        bottlenecks,
        observer: None,
    };
    let views = state.identify_bottlenecks(Some(1), 10).unwrap();
    assert_eq!(views.len(), 3);
    assert!(views
        .iter()
        .all(|v| v.target_kind == "intraprocedural_branch"));
    let ctx = state
        .find_nearest_path_for_jump(Some(2), None, Some(7))
        .unwrap();
    assert_eq!(ctx.target_func_index, 2);
    assert_eq!(ctx.reference_driver_id, 8);
    assert_eq!(ctx.uncovered_branch_conditions[0].jump_id, 7);
    assert_eq!(ctx.uncovered_branch_conditions[0].line, 17);
    assert_eq!(
        ctx.uncovered_branch_conditions[0].required_direction,
        "false"
    );
    assert_eq!(
        ctx.uncovered_branch_conditions[0].source_line,
        "if (buffer_at_offset(input_buffer)[0] == '\\0')"
    );
    let other = state
        .find_nearest_path_for_jump(None, Some("parse_string"), Some(6))
        .unwrap();
    assert_eq!(
        other.uncovered_branch_conditions[0].required_direction,
        "true"
    );
    assert_eq!(other.uncovered_branch_conditions[0].line, 16);
    assert!(state
        .find_nearest_path_for_jump(Some(1), None, Some(7))
        .is_err());
    assert!(state.find_nearest_path(Some(2), None).is_ok());

    let mut legacy = serde_json::to_value(&views[0]).unwrap();
    legacy.as_object_mut().unwrap().remove("target_kind");
    for branch in legacy["uncovered_branch_conditions"]
        .as_array_mut()
        .unwrap()
    {
        branch.as_object_mut().unwrap().remove("file_path");
        branch.as_object_mut().unwrap().remove("source_context");
        for key in [
            "raw_direction",
            "source_direction",
            "direction_confidence",
            "observed_directions",
        ] {
            branch.as_object_mut().unwrap().remove(key);
        }
    }
    let restored: BottleneckCandidateView = serde_json::from_value(legacy).unwrap();
    assert_eq!(restored.func_index, views[0].func_index);
    assert_eq!(
        restored.uncovered_branch_conditions[0].required_direction,
        views[0].uncovered_branch_conditions[0].required_direction
    );
}

#[test]
fn verification_modes_and_real_mcp_calls_preserve_report_schema() {
    use prompt_fuzz::agentgen::{
        mcp::{handle_jsonrpc_message, verification_mode, TargetMcpBackend},
        verify::{verify_driver_source, VerificationMode},
    };
    assert_eq!(
        verification_mode(&json!({})).unwrap(),
        VerificationMode::CompileOnly
    );
    for (name, mode) in [
        ("compile_only", VerificationMode::CompileOnly),
        ("full", VerificationMode::Full),
    ] {
        assert_eq!(serde_json::to_value(mode).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<VerificationMode>(json!(name)).unwrap(),
            mode
        );
        assert_eq!(verification_mode(&json!({"mode": name})).unwrap(), mode);
    }
    for invalid in [
        json!(null),
        json!(true),
        json!("compile-only"),
        json!("unknown"),
    ] {
        assert!(verification_mode(&json!({"mode": invalid})).is_err());
    }
    let backend = TargetMcpBackend::new("unused_precheck_target", true);
    let list = handle_jsonrpc_message(
        &json!({"jsonrpc":"2.0", "id":1, "method":"tools/list"}),
        &backend,
    )
    .unwrap();
    let tool = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "verify_driver_usability")
        .unwrap();
    assert_eq!(
        tool["inputSchema"]["properties"]["mode"]["enum"],
        json!(["compile_only", "full"])
    );
    assert_eq!(
        tool["inputSchema"]["properties"]["mode"]["default"],
        "compile_only"
    );
    // Invalid escapes are rejected before any target/build lookup in both modes.
    let bad_code = r#"const char *s = "\q";"#;
    for mode in [None, Some("compile_only"), Some("full"), Some("invalid")] {
        let mut args = json!({"driver_code": bad_code, "check_new_coverage": true});
        if let Some(mode) = mode {
            args["mode"] = json!(mode);
        }
        let reply = handle_jsonrpc_message(&json!({"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{"name":"verify_driver_usability", "arguments":args}}), &backend).unwrap();
        assert_eq!(reply["result"]["isError"], mode == Some("invalid"));
        if mode != Some("invalid") {
            let report: DriverVerificationReport =
                serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(report.stage_reached, "precheck");
            assert!(!report.compilable && !report.executable && !report.usable);
            assert_eq!(report.new_branch_count, None);
        }
    }
    let disabled = TargetMcpBackend::new("unused", false);
    let denied = disabled
        .call_tool("verify_driver_usability", &json!({"driver_code":bad_code}))
        .unwrap_err();
    assert!(denied.to_string().contains("disabled"));
    assert_eq!(
        verify_driver_source("unused", bad_code, false)
            .unwrap()
            .stage_reached,
        "precheck"
    );
}

#[test]
fn compile_only_cli_checks_syntax_and_target_linking_without_executing() {
    use std::{fs, process::Command};
    let scratch = tempfile::tempdir().unwrap();
    let compiler = scratch.path().join("clang++");
    fs::write(
        &compiler,
        r#"#!/bin/sh
printf '%s\n' "$*" >> "$VERIFY_CALLS"
if [ "$1" = '-v' ]; then exit 0; fi
for arg in "$@"; do
    if [ "$arg" = '-fsyntax-only' ]; then
        if [ "$VERIFY_FAIL" = 'syntax' ]; then echo "expected ';'" >&2; exit 1; fi
        exit 0
    fi
done
if [ "$VERIFY_FAIL" = 'link' ]; then echo 'undefined reference to target_api' >&2; exit 1; fi
while [ "$#" -gt 0 ]; do
    if [ "$1" = '-o' ]; then shift; binary_out="$1"; break; fi
    shift
done
printf '#!/bin/sh\necho executed > "$VERIFY_EXECUTED"\nexit 87\n' > "$binary_out"
/bin/chmod +x "$binary_out"
"#,
    )
    .unwrap();
    fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
    let candidate = scratch.path().join("candidate.cc");
    fs::write(&candidate, "extern \"C\" int LLVMFuzzerTestOneInput(const unsigned char *, unsigned long) { return 0; }").unwrap();
    let calls = scratch.path().join("calls");
    let executed = scratch.path().join("executed");
    let output_dir = scratch.path().join("output");
    fs::create_dir_all(output_dir.join("misc")).unwrap();
    // The fast path needs build configuration only, even with an invalid checkpoint.
    fs::write(
        output_dir.join("misc/refiner_checkpoint.json"),
        "invalid checkpoint",
    )
    .unwrap();
    for (failure, expected_stage) in [("", "compile_only"), ("syntax", "syntax"), ("link", "link")]
    {
        fs::write(&calls, "").unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_agentgen_tool"))
            .args(["verify-driver", "--target", "cJSON", "--driver-file"])
            .arg(&candidate)
            .args(["--mode", "compile-only", "--check-new-coverage"])
            .env("PATH", scratch.path())
            .env("LIB_OUTPUT_SUBDIR", &output_dir)
            .env("VERIFY_CALLS", &calls)
            .env("VERIFY_EXECUTED", &executed)
            .env("VERIFY_FAIL", failure)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: DriverVerificationReport = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report.stage_reached, expected_stage);
        assert!(!report.executable && !report.usable);
        assert_eq!(report.new_branch_count, None);
        assert!(!executed.exists());
        let log = fs::read_to_string(&calls).unwrap();
        assert!(log.contains("-fsyntax-only"));
        if failure == "syntax" {
            assert_eq!(log.lines().count(), 2); // version + syntax, no link
        } else {
            assert_eq!(log.lines().count(), 3); // version + syntax + link
            assert!(log.contains("libcjson_fuzzer.a"));
        }
        if failure.is_empty() {
            assert!(report.compilable);
            assert_eq!(report.error_kind, None);
            assert_eq!(report.useful, None);
        }
    }
}

#[test]
fn legacy_branch_views_recover_raw_boolean_and_switch_directions() {
    use prompt_fuzz::agentgen::analysis::BranchConditionView;
    for (direction, raw) in [("true", 1), ("false", 0), ("case 42", 42), ("default", -1)] {
        let view: BranchConditionView = serde_json::from_value(json!({
            "jump_id": 123, "line": 2714, "col": 9, "required_direction": direction,
            "source_line": "if (!item)"
        }))
        .unwrap();
        assert_eq!(view.raw_direction, raw);
        assert_eq!(view.source_direction, None);
        assert_eq!(view.direction_confidence, "ir_raw");
        assert!(view.observed_directions.is_empty());
    }
}

#[test]
fn persisted_candidates_are_rechecked_and_evidence_uses_the_same_snapshot() {
    use prompt_fuzz::agentgen::analysis::{CoverageEvidenceQuery, LoadedTargetState, TargetStatus};
    use prompt_fuzz::dynamic_analysis_helper::{
        find_intraprocedural_branch_bottlenecks, DynamicJumpInfo, MyInstrumentationMonitor,
    };
    let root = tempfile::tempdir().unwrap();
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json")).unwrap();
    let monitor: MyInstrumentationMonitor = serde_json::from_value(json!({
        "project_name": "fixture", "misc_dir": root.path(), "shm_tmp_dir": root.path(),
        "static_info": fixture["static_info"], "dynamic_info": fixture["dynamic_info"]
    }))
    .unwrap();
    let mut targets = find_intraprocedural_branch_bottlenecks(
        &monitor.static_info.lock().unwrap(),
        &monitor.dynamic_info.lock().unwrap(),
    );
    let mut bottlenecks = vec![];
    while let Some(b) = targets.pop_min() {
        bottlenecks.push(b);
    }
    let target = bottlenecks[0].clone();
    let required = &target.most_relevant_path[0];
    let mut function_target = target.clone();
    function_target.function = monitor.static_info.lock().unwrap().funcs[3].clone();
    bottlenecks.push(function_target.clone());
    let state = LoadedTargetState {
        deopt: Default::default(),
        misc_dir: root.path().into(),
        monitor: Some(monitor),
        bottlenecks,
        observer: None,
    };
    let original = state.identify_bottlenecks(None, 50).unwrap();
    assert_eq!(original.len(), 4);
    assert!(original
        .iter()
        .all(|v| v.target_status == TargetStatus::CurrentlyUncovered));
    let original_snapshot = original[0].snapshot_id.clone();
    {
        let mut dynamic = state.monitor.as_ref().unwrap().dynamic_info.lock().unwrap();
        dynamic
            .traces_for_function
            .entry(target.function.func_index)
            .or_default()
            .insert(
                &vec![DynamicJumpInfo {
                    jump_id: required.jump_id,
                    jump_true_count: u64::from(required.jump_direction == 1),
                    jump_false_count: u64::from(required.jump_direction == 0),
                    ..Default::default()
                }],
                999,
                target.most_relevant_api_id,
            );
        dynamic
            .traces_for_function
            .entry(3)
            .or_default()
            .insert(&vec![], 999, 1);
    }
    let current = state.identify_bottlenecks(None, 50).unwrap();
    assert_eq!(current.len(), 2);
    let historical = state
        .identify_bottlenecks_with_options(None, 50, true)
        .unwrap();
    assert_eq!(
        historical
            .iter()
            .filter(|v| v.target_status == TargetStatus::Covered)
            .count(),
        2
    );
    let context = state
        .find_nearest_path_for_jump(
            Some(target.function.func_index),
            None,
            Some(required.jump_id),
        )
        .unwrap();
    assert_eq!(context.target_status, TargetStatus::Covered);
    assert_ne!(context.snapshot_id, original_snapshot);
    assert_eq!(context.snapshot_id, current[0].snapshot_id);
    assert!(context.uncovered_branch_conditions[0]
        .observed_directions
        .contains(&required.jump_direction));
    assert_eq!(context.measurement_quality.measurement_complete, None);
    let evidence = state
        .get_coverage_evidence(&CoverageEvidenceQuery {
            jump_id: Some(required.jump_id),
            direction: Some(required.jump_direction),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(evidence["snapshot_id"], context.snapshot_id);
    assert_eq!(
        evidence["matches"][0]["jumps"][0]["target_status"],
        "covered"
    );
    let status = state.get_instrumentation_status();
    assert_eq!(status["snapshot_id"], context.snapshot_id);
    assert_eq!(status["protocol_status"], "legacy_unversioned");
    assert!(!status["missing_data_diagnostics"]
        .as_array()
        .unwrap()
        .is_empty());
    // Empty dynamic observations are unknown, and never actionable misses.
    *state.monitor.as_ref().unwrap().dynamic_info.lock().unwrap() =
        DynamicInfoForAnalysis::default();
    assert!(state.identify_bottlenecks(None, 50).unwrap().is_empty());
    assert!(state
        .identify_bottlenecks_with_options(None, 50, true)
        .unwrap()
        .iter()
        .all(|v| v.target_status == TargetStatus::Unknown));
    let evidence = state
        .get_coverage_evidence(&CoverageEvidenceQuery {
            func_index: Some(3),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(evidence["matches"][0]["function_hit"], Value::Null);
    assert_eq!(evidence["matches"][0]["target_status"], "unknown");
    assert_eq!(
        state.get_instrumentation_status()["snapshot_status"],
        "no_dynamic_observations"
    );
}

#[test]
fn snapshot_identity_survives_legacy_reload_and_owner_set_order() {
    use prompt_fuzz::agentgen::analysis::evidence_snapshot_id;
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json")).unwrap();
    let mut dynamic: DynamicInfoForAnalysis =
        serde_json::from_value(fixture["dynamic_info"].clone()).unwrap();
    dynamic
        .traces_for_function
        .entry(3)
        .or_default()
        .insert(&vec![], 500, 1);
    dynamic
        .traces_for_function
        .entry(3)
        .or_default()
        .insert(&vec![], 200, 1);
    let reloaded: DynamicInfoForAnalysis =
        serde_json::from_slice(&serde_json::to_vec(&dynamic).unwrap()).unwrap();
    assert_eq!(
        evidence_snapshot_id(&dynamic),
        evidence_snapshot_id(&reloaded)
    );
    dynamic
        .traces_for_function
        .entry(3)
        .or_default()
        .insert(&vec![], 201, 1);
    assert_ne!(
        evidence_snapshot_id(&dynamic),
        evidence_snapshot_id(&reloaded)
    );
}

#[test]
fn typed_switch_mcp_views_keep_negative_case_default_gain_and_confidence_separate() {
    use prompt_fuzz::agentgen::analysis::{CoverageEvidenceQuery, LoadedTargetState, TargetStatus};
    use prompt_fuzz::dynamic_analysis_helper::{
        find_intraprocedural_branch_bottlenecks, MyInstrumentationMonitor,
    };
    use prompt_fuzz::feedback::clang_coverage::SourceCoverage;
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json")).unwrap();
    let root = tempfile::tempdir().unwrap();
    let monitor: MyInstrumentationMonitor = serde_json::from_value(json!({
        "project_name":"fixture", "misc_dir":root.path(), "shm_tmp_dir":root.path(),
        "static_info":fixture["static_info"], "dynamic_info":{"traces_for_function": {}}
    }))
    .unwrap();
    let (func_id, jump_id, file) = {
        let mut info = monitor.static_info.lock().unwrap();
        let jump = &mut info.jumps[1];
        jump.jump_type = "switch".into();
        let func_id = jump.func_index;
        let jump_id = jump.jump_id;
        let file = info.funcs[func_id].file_path.clone();
        info.jumps[1].branch_metadata = serde_json::from_value(json!({
            "condition_kind":"switch", "condition_bitwidth":32, "ir_confidence":"ir_exact",
            "source_mapping":"source_unknown", "arms":[
                {"arm_id":0,"arm_kind":"default","raw_direction":0,"edge_dominated_blocks":1,
                    "reachable_blocks":4,"exclusive_source_lines":[{"file":file,"line":3}]},
                {"arm_id":1,"arm_kind":"case","raw_direction":1,"case_bitwidth":32,"case_value":"0xffffffff",
                    "edge_dominated_blocks":3,"reachable_blocks":8,"exclusive_source_lines":[{"file":file,"line":4},{"file":file,"line":5}]},
                {"arm_id":2,"arm_kind":"case","raw_direction":2,"case_bitwidth":32,"case_value":"0x00000007"}
            ]
        })).unwrap();
        let measured = SourceCoverage {
            measured_files: HashSet::from([file.clone()]),
            ..Default::default()
        };
        info.refresh_arm_gains(Some(&measured));
        (func_id, jump_id, file)
    };
    {
        let mut dynamic = monitor.dynamic_info.lock().unwrap();
        dynamic.switch_measurement_complete = Some(true);
        let hit = prompt_fuzz::dynamic_analysis_helper::DynamicJumpInfo {
            jump_id,
            switch_arm_counts: HashMap::from([(2, 1)]),
            ..Default::default()
        };
        dynamic
            .traces_for_function
            .entry(func_id)
            .or_default()
            .insert(&vec![hit], 8, func_id);
    }
    let mut heap = find_intraprocedural_branch_bottlenecks(
        &monitor.static_info.lock().unwrap(),
        &monitor.dynamic_info.lock().unwrap(),
    );
    let mut bottlenecks = vec![];
    while let Some(target) = heap.pop_min() {
        bottlenecks.push(target);
    }
    assert_eq!(bottlenecks.len(), 2);
    let state = LoadedTargetState {
        deopt: Default::default(),
        misc_dir: root.path().into(),
        monitor: Some(monitor),
        bottlenecks,
        observer: None,
    };
    let ranked = state.identify_bottlenecks(None, 10).unwrap();
    assert_eq!(ranked[0].exclusive_uncovered_lines, Some(2));
    assert_eq!(ranked[0].gain_basis, "exclusive_uncovered_source_lines");
    assert_eq!(ranked[0].reachable_blocks, Some(8));
    let context = state
        .find_nearest_path_for_arm(Some(func_id), None, Some(jump_id), Some(1))
        .unwrap();
    let condition = &context.uncovered_branch_conditions[0];
    assert_eq!(
        condition
            .required_arm
            .as_ref()
            .unwrap()
            .case_value
            .as_deref(),
        Some("0xffffffff")
    );
    assert_eq!(condition.branch_metadata.ir_confidence, "ir_exact");
    assert_eq!(condition.branch_metadata.source_mapping, "source_unknown");
    assert_eq!(condition.source_direction, None);
    assert_eq!(context.target_status, TargetStatus::CurrentlyUncovered);
    let prompt = prompt_fuzz::agentgen::analysis::build_nearest_path_context(
        &state.bottlenecks[0],
        &state.monitor.as_ref().unwrap().static_info.lock().unwrap(),
        None,
        None,
    );
    let serialized = serde_json::to_value(&prompt).unwrap();
    assert!(!serialized["uncovered_branch_conditions"][0]["arms"]
        .as_array()
        .unwrap()
        .is_empty());
    for arm in [0, 1, 2] {
        let evidence = state
            .get_coverage_evidence(&CoverageEvidenceQuery {
                jump_id: Some(jump_id),
                arm_id: Some(arm),
                file_path: Some(file.clone()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            evidence["matches"][0]["jumps"][0]["target_status"],
            if arm == 2 {
                "covered"
            } else {
                "currently_uncovered"
            }
        );
    }
    state
        .monitor
        .as_ref()
        .unwrap()
        .dynamic_info
        .lock()
        .unwrap()
        .switch_measurement_complete = Some(false);
    let evidence = state
        .get_coverage_evidence(&CoverageEvidenceQuery {
            jump_id: Some(jump_id),
            arm_id: Some(0),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        evidence["matches"][0]["jumps"][0]["target_status"],
        "unknown"
    );
}

#[test]
fn frequency_provenance_and_operands_reach_mcp_evidence_and_nearest_context() {
    use prompt_fuzz::agentgen::analysis::{CoverageEvidenceQuery, LoadedTargetState};
    use prompt_fuzz::dynamic_analysis_helper::{
        find_intraprocedural_branch_bottlenecks, input_content_id, BranchFrequencySummary,
        MyInstrumentationMonitor, OperandSummary,
    };
    let root = tempfile::tempdir().unwrap();
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json")).unwrap();
    let monitor: MyInstrumentationMonitor = serde_json::from_value(json!({
        "project_name":"fixture","misc_dir":root.path(),"shm_tmp_dir":root.path(),
        "static_info":fixture["static_info"],"dynamic_info":fixture["dynamic_info"]
    }))
    .unwrap();
    let mut targets = find_intraprocedural_branch_bottlenecks(
        &monitor.static_info.lock().unwrap(),
        &monitor.dynamic_info.lock().unwrap(),
    );
    let target = targets.pop_min().unwrap();
    let jump = target.most_relevant_path[0].jump_id;
    let input = input_content_id(b"representative bytes");
    {
        let mut dynamic = monitor.dynamic_info.lock().unwrap();
        let summary = BranchFrequencySummary {
            execution_count: 1000,
            distinct_input_count: 2,
            distinct_driver_count: 1,
            count_saturated: true,
            observed_arm_counts: HashMap::from([(1, 1000)]),
            representative_input_id: Some(input.clone()),
            ..Default::default()
        };
        dynamic.branch_frequencies.insert(jump, summary.clone());
        dynamic
            .function_frequencies
            .insert(target.function.func_index, summary);
        dynamic.operand_summaries.insert(
            jump,
            HashMap::from([(
                0,
                OperandSummary {
                    kind: "pointer".into(),
                    null_count: 1000,
                    execution_count: 1000,
                    ..Default::default()
                },
            )]),
        );
        dynamic
            .switch_operand_distributions
            .insert(jump, HashMap::from([(7, 1000)]));
    }
    let state = LoadedTargetState {
        deopt: Default::default(),
        misc_dir: root.path().into(),
        monitor: Some(monitor),
        bottlenecks: vec![target.clone()],
        observer: None,
    };
    let ctx = state
        .find_nearest_path_for_jump(Some(target.function.func_index), None, Some(jump))
        .unwrap();
    assert_eq!(ctx.branch_frequencies[&jump].execution_count, 1000);
    assert_eq!(
        ctx.branch_frequencies[&jump].representative_input_id,
        Some(input.clone())
    );
    assert_eq!(
        ctx.function_frequency.as_ref().unwrap().execution_count,
        1000
    );
    assert_eq!(ctx.operand_summaries[&jump][&0].null_count, 1000);
    let evidence = state
        .get_coverage_evidence(&CoverageEvidenceQuery {
            jump_id: Some(jump),
            ..Default::default()
        })
        .unwrap();
    let branch = &evidence["matches"][0]["jumps"][0];
    assert_eq!(branch["frequency_summary"]["execution_count"], 1000);
    assert_eq!(
        branch["frequency_summary"]["representative_input_id"],
        input
    );
    assert_eq!(branch["operand_summaries"]["0"]["null_count"], 1000);
    assert_eq!(branch["switch_operand_distribution"]["7"], 1000);
    assert_eq!(evidence["snapshot_id"], ctx.snapshot_id);
}

#[test]
fn batch4_operand_origins_and_stage_budgets_reach_mcp_views() {
    use prompt_fuzz::{
        agentgen::analysis::{CoverageEvidenceQuery, LoadedTargetState},
        dynamic_analysis_helper::{
            find_intraprocedural_branch_bottlenecks, MyInstrumentationMonitor, OperandOrigin,
        },
        refiner::reporting::{allocate_budget, BudgetPolicy, Progress, WorkStage},
    };
    let root = tempfile::tempdir().unwrap();
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/cjson_intra_frontier.json")).unwrap();
    let monitor: MyInstrumentationMonitor = serde_json::from_value(json!({
        "project_name":"fixture", "misc_dir":root.path(),"shm_tmp_dir":root.path(),
        "static_info":fixture["static_info"],"dynamic_info":fixture["dynamic_info"]
    }))
    .unwrap();
    let target = find_intraprocedural_branch_bottlenecks(
        &monitor.static_info.lock().unwrap(),
        &monitor.dynamic_info.lock().unwrap(),
    )
    .pop_min()
    .unwrap();
    let jump = target.most_relevant_path[0].jump_id;
    monitor.static_info.lock().unwrap().jumps[jump]
        .branch_metadata
        .operand_origins = vec![OperandOrigin {
        kind: "ArgumentField".into(),
        arg_index: Some(0),
        arg_name: Some("s".into()),
        field_name: Some("level".into()),
        offset: Some(4),
        confidence: "local_hint".into(),
        ..Default::default()
    }];
    let mut progress = Progress::default();
    progress.budget_decisions.push(allocate_budget(
        BudgetPolicy::RoiAdaptive,
        1,
        WorkStage::ALL.into_iter().map(|s| (s, 3)).collect(),
        &Default::default(),
        1,
        6,
        6,
    ));
    std::fs::write(
        root.path().join("refiner_progress.json"),
        serde_json::to_vec(&progress).unwrap(),
    )
    .unwrap();
    let state = LoadedTargetState {
        deopt: Default::default(),
        misc_dir: root.path().into(),
        monitor: Some(monitor),
        bottlenecks: vec![target.clone()],
        observer: None,
    };
    let evidence = state
        .get_coverage_evidence(&CoverageEvidenceQuery {
            jump_id: Some(jump),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        evidence["matches"][0]["jumps"][0]["operand_origins"][0]["field_name"],
        "level"
    );
    let context = state
        .find_nearest_path_for_jump(Some(target.function.func_index), None, Some(jump))
        .unwrap();
    assert_eq!(
        context.uncovered_branch_conditions[0]
            .branch_metadata
            .operand_origins[0]
            .offset,
        Some(4)
    );
    let status = state.get_instrumentation_status();
    assert_eq!(status["budget_policy"], "roi_adaptive");
    assert_eq!(status["budget_decisions"][0]["allocations"]["API"], 2);
    let summary = serde_json::to_value(state.coverage_summary()).unwrap();
    assert_eq!(summary["budget_decisions"], status["budget_decisions"]);
    assert_eq!(summary["budget_policy"], status["budget_policy"]);
}
