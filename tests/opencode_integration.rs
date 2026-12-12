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
    })).unwrap();
    let state = LoadedTargetState {
        deopt: Default::default(), misc_dir: root.path().into(), monitor: Some(monitor),
        bottlenecks: vec![], observer: None,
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
    static_info.jumps = vec![
        InstrumentedJump {
            col: 5,
            func_index: 1,
            jump_id: 0,
            line: 2,
            jump_type: "if".to_string(),
        },
        InstrumentedJump {
            col: 5,
            func_index: 1,
            jump_id: 1,
            line: 3,
            jump_type: "if".to_string(),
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
        function: static_info.funcs[2].clone(),
        most_relevant_driver_id: 7,
        most_relevant_api_id: 0,
        most_relevant_caller_id: 1,
        most_relevant_path: vec![
            ConditionalJump {
                jump_id: 0,
                jump_direction: 1,
                jump_type: "if".to_string(),
            },
            ConditionalJump {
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
    assert_eq!(cfg["agent"]["ag-agent"]["permission"]["agentgen_*"], "allow");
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
    assert_eq!(ctx.uncovered_branch_conditions[0].required_direction, "false");
    assert!(ctx.uncovered_branch_conditions[0]
        .source_line
        .contains("p->bd == 8"));
    assert!(ctx
        .reference_driver_code
        .as_deref()
        .unwrap()
        .contains("LLVMFuzzerTestOneInput"));

    // Call context lookup
    let call_ctx =
        query_call_context_in_memory(&static_info, Some(&dyn_info), None, Some("av1_fwd_txfm"), 10)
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
        &ProgramError::Execute("ERROR: AddressSanitizer: heap-buffer-overflow\nSUMMARY: ...".into()),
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
            "get_coverage_summary" => Ok(json!({"project": "demo", "observer_covered_branches": 42})),
            "find_nearest_path" => Ok(json!({"query": args["query"], "remaining_jumps": 1})),
            other => Err(eyre!("unknown tool {}", other)),
        }
    }
}

#[test]
fn test_mcp_stdio_protocol_roundtrip() {
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#, "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_coverage_summary","arguments":{}}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nonexistent","arguments":{}}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":5,"method":"unknown/method"}"#, "\n",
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
    assert_eq!(tools.len(), 6);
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
