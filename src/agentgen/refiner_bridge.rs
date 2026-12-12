use std::{io::Write, path::PathBuf};

use log::{info, warn};
use serde::Deserialize;

use crate::{
    config::{self, get_library_name},
    deopt::Deopt,
    dynamic_analysis_helper::{
        extract_useful_error_message, BottleneckFunction, DriverFromLLM, RefineError,
        StaticInfoFromInstrumentation,
    },
    program::gadget::dump_func_gadgets_tostr,
    request::{
        openai::strip_code_wrapper,
        opencode::{
            extract_json_payload, resolve_agentgen_mcp_command, resolve_target_workspace_dir,
            run_opencode, OpenCodeOptions, OpenCodeResponse,
        },
    },
};

use super::analysis::build_nearest_path_context;
use crate::refiner::budget::TargetDeadline;

#[derive(Debug, Deserialize)]
struct EasyDecision {
    is_easy: bool,
    thought: String,
}

fn format_branch_conditions(ctx: &super::analysis::NearestPathContext) -> String {
    if ctx.uncovered_branch_conditions.is_empty() {
        return "(none recorded)".to_string();
    }
    ctx.uncovered_branch_conditions
        .iter()
        .map(|b| {
            format!(
                "- jump_id={} file={} line={} ({}): {}\nLLVM IR condition: {}\nStructured IR facts and successor arms: {}\nOperand origin hints (local analysis): {}\nRequired arm: {}\nSource context (±10 lines):\n```cpp\n{}\n```",
                b.jump_id,
                b.file_path,
                b.line,
                if let Some(source) = b.source_direction {
                    format!("calibrated source condition: {}; LLVM IR direction {}", source, b.raw_direction)
                } else if b.observed_directions.contains(&b.raw_direction) {
                    format!("required LLVM IR branch direction {} ({}) is already observed; observed LLVM IR directions {:?}; source predicate polarity uncalibrated", b.raw_direction, b.required_direction, b.observed_directions)
                } else {
                    format!("unobserved LLVM IR branch direction {} ({}); observed LLVM IR directions {:?}; source predicate polarity uncalibrated: do not equate IR true/false with the C source expression", b.raw_direction, b.required_direction, b.observed_directions)
                },
                if b.source_line.is_empty() {
                    "<source unavailable>"
                } else {
                    b.source_line.as_str()
                },
                if b.ir_condition.is_empty() { "<unavailable in legacy metadata>" } else { b.ir_condition.as_str() },
                serde_json::to_string(&b.branch_metadata).unwrap(),
                serde_json::to_string(&b.branch_metadata.operand_origins).unwrap(),
                serde_json::to_string(&b.required_arm).unwrap(),
                b.source_context,
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn bundled_branch_context(ctx: &super::analysis::NearestPathContext) -> String {
    let mut text = format!(
        "{}\n\nTarget kind: {}\nTarget function (first ~35 lines):\n```cpp\n{}\n```\nObservation scope: {}; target status: {:?}; snapshot: {}.\nMeasurement quality: {}",
        format_branch_conditions(ctx),
        ctx.target_kind,
        ctx.target_function_preview,
        ctx.observation_scope, ctx.target_status,
        if ctx.snapshot_id.is_empty() { "unavailable" } else { &ctx.snapshot_id },
        serde_json::to_string(&ctx.measurement_quality).unwrap(),
    );
    if !ctx.branch_frequencies.is_empty() || ctx.function_frequency.is_some() {
        text.push_str(&format!(
            "\nHit frequencies and input provenance: {}",
            serde_json::json!({
                "branches": ctx.branch_frequencies, "function": ctx.function_frequency,
            })
        ));
    }
    if !ctx.operand_summaries.is_empty() {
        text.push_str(&format!(
            "\nObserved operand summaries: {}; measurement complete: {:?}",
            serde_json::to_string(&ctx.operand_summaries).unwrap(),
            ctx.operand_measurement_complete
        ));
    }
    if !ctx.switch_operand_distributions.is_empty() {
        text.push_str(&format!("\nSwitch operand distribution (up to 16 values per jump): {}; dropped observations: {}",
            serde_json::to_string(&ctx.switch_operand_distributions).unwrap(),serde_json::to_string(&ctx.switch_operand_distribution_dropped_counts).unwrap()));
    }
    text
}

fn pick_branch_options(
    system: String,
    workspace: Option<PathBuf>,
    mcp: Option<Vec<String>>,
) -> OpenCodeOptions {
    let mut opts = OpenCodeOptions::agentic_readonly(
        "agentgen-pick-branch",
        "AgentGen bottleneck feasibility evaluator",
        system,
        workspace,
        mcp,
    );
    opts.max_steps = opts.max_steps.min(8);
    opts
}

fn target_workspace_dir(project_name: &str) -> Option<PathBuf> {
    Deopt::new(project_name.to_string())
        .ok()
        .and_then(|d| d.get_library_build_dir().ok())
        .and_then(|dir| resolve_target_workspace_dir(&dir))
}

/// Paper Table 1 (`PickBranch`): evaluate whether a bottleneck function is practically
/// reachable by minimally revising the nearest executable reference driver, using OpenCode
/// with read-only codebase access and AgentGen MCP analysis tools.
pub async fn evaluate_bottleneck_feasibility_with_opencode(
    bottleneck: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    driver_path_cc: PathBuf,
    driver_path_c: PathBuf,
    prompt_record_file: &mut std::fs::File,
) -> Result<(bool, String), RefineError> {
    let project_name = get_library_name();
    let ctx = build_nearest_path_context(
        bottleneck,
        static_info,
        Some(driver_path_cc),
        Some(driver_path_c),
    );
    let workspace_dir = target_workspace_dir(&project_name);
    let mcp_cmd = resolve_agentgen_mcp_command(&project_name, false);

    let system_prompt = format!(
        "You are AgentGen's bottleneck triage agent (PickBranch) for the C/C++ library `{project}`.\n\
         You have read-only access to the target library source code and AgentGen's path-aware analysis MCP tools \
         (`query_call_context`, `find_nearest_path`, `query_api_gadgets`).\n\
         Do NOT modify any files. Inspect only what is needed to judge whether the target bottleneck can be reached \
         by a small, local revision of the executable reference driver.\n\
         Step budget: use at most 4-6 focused tool calls, rely on the bundled source context, \
         and reserve the final step for JSON. Stop inspecting early enough to answer.\n\
         Your FINAL reply MUST be a single JSON object with exactly two fields:\n\
         {{\"is_easy\": true/false, \"thought\": \"concise technical reasoning\"}}\n\
         Do not wrap with extra commentary outside the JSON.",
        project = project_name
    );

    let branch_text = bundled_branch_context(&ctx);
    let call_chain = if ctx.call_chain_from_entry.is_empty() {
        "(unavailable)".to_string()
    } else {
        ctx.call_chain_from_entry.join(" -> ")
    };

    let user_prompt = format!(
        "Target project: `{project}`\n\
         Target bottleneck function: `{sig}` (func_index={idx}, file={file})\n\
         Entry distance: {dist}, matched prefix jumps: {matched}/{total}, remaining uncovered jumps: {rem}\n\
         Call chain from LLVMFuzzerTestOneInput: {chain}\n\
         Caller: `{caller}`\n\n\
         Remaining uncovered branch conditions Delta(d_ref, pi_b):\n{branches}\n\n\
         Reference executable driver (id={driver_id}):\n```cpp\n{driver_code}\n```\n\n\
         Caller source snippet:\n```cpp\n{caller_src}\n```\n\n\
         Decide whether this bottleneck is realistically reachable by minimally revising the reference driver. \
         You may inspect headers/source files or call `agentgen_query_call_context` if needed. \
         Return ONLY JSON: {{\"is_easy\": boolean, \"thought\": string}}.",
        project = project_name,
        sig = ctx.target_signature,
        idx = ctx.target_func_index,
        file = ctx.target_file_path,
        dist = ctx.entry_distance,
        matched = ctx.matched_prefix_jumps,
        total = ctx.total_path_jumps,
        rem = ctx.remaining_jumps,
        chain = call_chain,
        caller = ctx.caller_signature.as_deref().unwrap_or("(unknown)"),
        branches = branch_text,
        driver_id = ctx.reference_driver_id,
        driver_code = ctx
            .reference_driver_code
            .as_deref()
            .unwrap_or("(driver source unavailable)"),
        caller_src = ctx
            .caller_source
            .as_deref()
            .unwrap_or("(caller source unavailable)"),
    );

    writeln!(
        prompt_record_file,
        "[{}][opencode:pick_branch] request:\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        user_prompt
    )?;

    let mut opts = pick_branch_options(system_prompt, workspace_dir, mcp_cmd);
    opts.timeout_secs = opts.timeout_secs.min(45);
    let resp = run_opencode(&opts, &user_prompt)
        .await
        .map_err(|e| RefineError::OpenAI(format!("OpenCode pick_branch failed: {}", e)))?;

    writeln!(
        prompt_record_file,
        "[{}][opencode:pick_branch] response (tools={:?}, {:.1}s):\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        resp.tool_calls,
        resp.elapsed_secs,
        resp.text
    )?;

    let json_str = extract_json_payload(&resp.text).ok_or_else(|| {
        RefineError::Serde(format!(
            "No JSON object found in OpenCode pick_branch response: {}",
            resp.text
        ))
    })?;
    let parsed: EasyDecision = serde_json::from_str(&json_str).map_err(|e| {
        RefineError::Serde(format!(
            "Failed to parse EasyDecision JSON: {:?}, raw: {}",
            e, json_str
        ))
    })?;
    Ok((parsed.is_easy, parsed.thought))
}

/// Paper Table 1 (`GenerateDriver` / `RefineDriver`):
/// Synthesize or refine a fuzz driver targeting a bottleneck branch using OpenCode
/// with read-only codebase inspection + AgentGen MCP tools (including optional
/// `verify_driver_usability` pre-checks).
pub async fn generate_driver_for_bottleneck_with_opencode(
    bottleneck: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    driver_path_cc: PathBuf,
    driver_path_c: PathBuf,
    prompt_record_file: &mut std::fs::File,
    last_error_msg: &Option<String>,
    last_error_program: &Option<String>,
    last_thought: &Option<String>,
) -> Result<DriverFromLLM, RefineError> {
    generate_driver_for_bottleneck_with_opencode_session(
        bottleneck,
        static_info,
        driver_path_cc,
        driver_path_c,
        prompt_record_file,
        last_error_msg,
        last_error_program,
        last_thought,
        &mut None,
    )
    .await
}

pub async fn generate_driver_for_bottleneck_with_opencode_session(
    bottleneck: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    driver_path_cc: PathBuf,
    driver_path_c: PathBuf,
    prompt_record_file: &mut std::fs::File,
    last_error_msg: &Option<String>,
    last_error_program: &Option<String>,
    last_thought: &Option<String>,
    session_id: &mut Option<String>,
) -> Result<DriverFromLLM, RefineError> {
    generate_driver_for_bottleneck_with_opencode_feedback(
        bottleneck,
        static_info,
        driver_path_cc,
        driver_path_c,
        prompt_record_file,
        last_error_msg,
        last_error_program,
        last_thought,
        session_id,
        None,
    )
    .await
}

pub async fn generate_driver_for_bottleneck_with_opencode_feedback(
    bottleneck: &BottleneckFunction,
    static_info: &StaticInfoFromInstrumentation,
    driver_path_cc: PathBuf,
    driver_path_c: PathBuf,
    prompt_record_file: &mut std::fs::File,
    last_error_msg: &Option<String>,
    last_error_program: &Option<String>,
    last_thought: &Option<String>,
    session_id: &mut Option<String>,
    target_feedback: Option<&crate::dynamic_analysis_helper::TargetFeedback>,
) -> Result<DriverFromLLM, RefineError> {
    let project_name = get_library_name();
    let ctx = build_nearest_path_context(
        bottleneck,
        static_info,
        Some(driver_path_cc),
        Some(driver_path_c),
    );
    let workspace_dir = target_workspace_dir(&project_name);
    let mcp_cmd =
        resolve_agentgen_mcp_command(&project_name, config::get_opencode_allow_mcp_verify());

    let apis = dump_func_gadgets_tostr();
    let apis_preview: String = if apis.len() > 16_000 {
        format!(
            "{}\n... (truncated; use `agentgen_query_api_gadgets` MCP tool to search all APIs)",
            &apis[..16_000]
        )
    } else {
        apis
    };

    let system_prompt = format!(
        "You are AgentGen's fuzz driver refinement agent for the C/C++ library `{project}`.\n\
         Your goal is to minimally revise an executable reference fuzz driver `d_ref` so that execution passes \
         the remaining uncovered branch conditions Delta(d_ref, pi_b), executing the required target direction.\n\n\
         Rules:\n\
         1. Preserve the working API invocation order, initialization logic, headers, and resource cleanup of `d_ref`.\n\
         2. Make focused, local edits that satisfy the blocking branch conditions.\n\
         3. You have read-only access to the target library source/headers (`read`/`grep`/`glob`/`list`) and \
            AgentGen MCP tools (`query_call_context`, `query_api_gadgets`, `find_nearest_path`, and optionally `verify_driver_usability`).\n\
         4. Do NOT edit target library files. Output the complete C/C++ fuzz driver containing `LLVMFuzzerTestOneInput`.\n\
         5. Release all allocated resources before returning (no memory/FD leaks, no UB/ASAN errors).\n\
         6. Step budget discipline: use at most 4-6 focused tool calls to verify exact types/constants/call sites, \
            and ALWAYS stop calling tools early enough to emit your final JSON response before hitting the step limit.\n\
         When `agentgen_verify_driver_usability` is available, you may call it once with \
         {{\"driver_code\": \"<complete candidate source>\", \"mode\": \"compile_only\"}} \
         to catch syntax/type/link errors (typically 1-2 seconds) before emitting final JSON.\n\
         7. Your FINAL reply MUST be a single valid JSON object with exact keys:\n\
            {{\"driver\": \"<complete C/C++ driver source>\", \"thought\": \"<concise explanation of the revision>\"}}\n\n\
         Exported `{project}` APIs (summary):\n{apis}",
        project = project_name,
        apis = apis_preview
    );

    let user_prompt = build_driver_user_prompt(
        bottleneck,
        &ctx,
        &project_name,
        last_error_msg,
        last_error_program,
        last_thought,
        target_feedback,
    );

    writeln!(
        prompt_record_file,
        "[{}][opencode:driver_gen] request:\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        user_prompt
    )?;

    let opts = OpenCodeOptions::agentic_readonly(
        "agentgen-driver-refiner",
        "AgentGen path-aware fuzz driver synthesis and refinement agent",
        system_prompt,
        workspace_dir,
        mcp_cmd,
    );

    let resp = run_with_session(opts, &user_prompt, session_id)
        .await
        .map_err(|e| RefineError::OpenAI(format!("OpenCode driver generation failed: {}", e)))?;

    writeln!(
        prompt_record_file,
        "[{}][opencode:driver_gen] response (tools={:?}, {:.1}s):\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        resp.tool_calls,
        resp.elapsed_secs,
        resp.text
    )?;

    info!(
        "OpenCode driver_gen completed for {} in {:.1}s (tool_calls={})",
        ctx.target_signature,
        resp.elapsed_secs,
        resp.tool_calls.len()
    );

    let json_str = extract_json_payload(&resp.text).ok_or_else(|| {
        warn!("OpenCode driver_gen response did not contain JSON");
        RefineError::Serde(format!(
            "No JSON object found in OpenCode driver_gen response: {}",
            resp.text
        ))
    })?;
    let parsed: DriverFromLLM = serde_json::from_str(&json_str).map_err(|e| {
        RefineError::Serde(format!(
            "parse DriverFromLLM from OpenCode failed: {:?}, raw: {}",
            e, json_str
        ))
    })?;
    Ok(DriverFromLLM {
        driver: strip_code_wrapper(&parsed.driver),
        thought: parsed.thought,
    })
}

fn build_driver_user_prompt(
    bottleneck: &BottleneckFunction,
    ctx: &super::analysis::NearestPathContext,
    project_name: &str,
    last_error_msg: &Option<String>,
    last_error_program: &Option<String>,
    last_thought: &Option<String>,
    target_feedback: Option<&crate::dynamic_analysis_helper::TargetFeedback>,
) -> String {
    let branch_text = bundled_branch_context(&ctx);
    let call_chain = if ctx.call_chain_from_entry.is_empty() {
        "(unavailable)".to_string()
    } else {
        ctx.call_chain_from_entry.join(" -> ")
    };

    let path_snippets = if ctx.path_source_snippets.is_empty() {
        "(none)".to_string()
    } else {
        ctx.path_source_snippets
            .iter()
            .map(|(name, body)| format!("// {}\n{}", name, body))
            .collect::<Vec<_>>()
            .join("\n\n")
    };

    let mut user_prompt = format!(
        "Action: {action}\n\
         Project: `{project}`\n\
         Target bottleneck function: `{sig}` (func_index={idx}, file={file})\n\
         Entry distance: {dist}, matched prefix jumps: {matched}/{total}, remaining uncovered jumps: {rem}\n\
         Call chain from LLVMFuzzerTestOneInput: {chain}\n\
         Caller: `{caller}`\n\n\
         Remaining uncovered branch conditions Delta(d_ref, pi_b):\n{branches}\n\n\
         Executable reference driver d_ref (id={driver_id}):\n```cpp\n{driver_code}\n```\n\n\
         Path source context:\n```cpp\n{snippets}\n```",
        action = if last_error_msg.is_some() {
            "RefineDriver"
        } else {
            "GenerateDriver"
        },
        project = project_name,
        sig = ctx.target_signature,
        idx = ctx.target_func_index,
        file = ctx.target_file_path,
        dist = ctx.entry_distance,
        matched = ctx.matched_prefix_jumps,
        total = ctx.total_path_jumps,
        rem = ctx.remaining_jumps,
        chain = call_chain,
        caller = ctx.caller_signature.as_deref().unwrap_or("(unknown)"),
        branches = branch_text,
        driver_id = ctx.reference_driver_id,
        driver_code = ctx
            .reference_driver_code
            .as_deref()
            .unwrap_or("(reference driver unavailable)"),
        snippets = path_snippets,
    );

    append_pick_branch_analysis(
        &mut user_prompt,
        bottleneck.thought_of_cover_it.as_deref(),
        last_error_msg.is_none(),
    );
    if let Some(feedback) = target_feedback {
        user_prompt.push_str(&feedback.prompt_text());
    }
    if let Some(err) = last_error_msg {
        let concise = extract_useful_error_message(err).unwrap_or_else(|| err.clone());
        user_prompt.push_str(&format!(
            "\n\nPrevious attempt verification feedback:\n{}\n",
            concise
        ));
        if let Some(prev_prog) = last_error_program {
            user_prompt.push_str(&format!(
                "\nPrevious candidate driver code:\n```cpp\n{}\n```\n",
                prev_prog
            ));
        }
    }

    if let Some(thought) = last_thought {
        user_prompt.push_str(&format!("\nPrevious thought:\n{}\n", thought));
    }

    user_prompt.push_str(
        "\nInspect the target library headers/source if needed to ensure exact types, constants, and API signatures, \
         then output ONLY the JSON object {\"driver\": \"...\", \"thought\": \"...\"}.",
    );

    user_prompt
}

fn append_pick_branch_analysis(prompt: &mut String, thought: Option<&str>, first_attempt: bool) {
    if first_attempt {
        if let Some(thought) = thought.filter(|t| !t.trim().is_empty()) {
            prompt.push_str(&format!("\n\nPickBranch source analysis and reachability plan:\n{thought}\nBuild on this analysis and apply its concrete input/state changes.\n"));
        }
    }
}

fn explicit_session_resume_error(message: &str) -> bool {
    let msg = message.to_ascii_lowercase();
    if msg.contains("timeout")
        || msg.contains("timed out")
        || msg.contains("rate limit")
        || msg.contains("429")
    {
        return false;
    }
    [
        "sessionnotfounderror",
        "session not found",
        "invalid session id",
        "session expired",
        "failed to resume session",
        "unable to resume session",
        "session does not exist",
    ]
    .iter()
    .any(|marker| msg.contains(marker))
        || (msg.contains("session") && msg.contains("not found"))
}

async fn run_session_attempt(
    opts: &mut OpenCodeOptions,
    prompt: &str,
    deadline: TargetDeadline,
) -> eyre::Result<OpenCodeResponse> {
    let remaining = deadline.remaining()?;
    opts.timeout_secs = opts.timeout_secs.min(remaining.as_secs().max(1));
    tokio::time::timeout(remaining, run_opencode(opts, prompt))
        .await
        .map_err(|_| eyre::eyre!("target deadline timed out during OpenCode request"))?
}

/// A session and deadline belong to one target's retry loop. Only explicit
/// resume errors justify a fresh session, using the same remaining budget.
async fn run_with_session(
    mut opts: OpenCodeOptions,
    prompt: &str,
    session_id: &mut Option<String>,
) -> eyre::Result<OpenCodeResponse> {
    let deadline = TargetDeadline::current();
    opts.session_id = session_id.clone();
    let response = match run_session_attempt(&mut opts, prompt, deadline).await {
        Err(err)
            if opts.session_id.is_some() && explicit_session_resume_error(&format!("{err:#}")) =>
        {
            warn!("OpenCode session resume failed; retrying fresh: {err}");
            *session_id = None;
            opts.session_id = None;
            run_session_attempt(&mut opts, prompt, deadline).await?
        }
        result => result?,
    };
    if let Some(id) = response
        .session_id
        .as_ref()
        .filter(|id| !id.trim().is_empty())
    {
        *session_id = Some(id.clone());
    }
    Ok(response)
}

/// Uncovered public API synthesis uses the same source inspection permissions
/// and MCP integration as branch refinement; legacy providers stay on chat.
pub async fn generate_api_driver_with_opencode(
    project: &str,
    system_prompt: &str,
    user_prompt: &str,
    session_id: &mut Option<String>,
) -> eyre::Result<String> {
    let opts = OpenCodeOptions::agentic_readonly(
        "agentgen-api-driver",
        "AgentGen uncovered public API driver synthesis",
        format!("{system_prompt}\nInspect the exact header declaration, struct definitions, and usage patterns for the target API before synthesizing a harness. You have read-only source and MCP access. Do not edit files. Use at most 4-6 focused tool calls and reserve the final step for JSON. When agentgen_verify_driver_usability is available, you may call it once with {{\"driver_code\":\"<complete candidate source>\",\"mode\":\"compile_only\"}} to catch syntax/type/link errors (typically 1-2 seconds) before emitting final JSON. Return only {{\"driver\":\"complete C/C++ LLVMFuzzerTestOneInput source\",\"thought\":\"concise reasoning\"}}."),
        target_workspace_dir(project),
        resolve_agentgen_mcp_command(project, config::get_opencode_allow_mcp_verify()),
    );
    Ok(run_with_session(opts, user_prompt, session_id).await?.text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn p1_first_generate_prompt_includes_pick_branch_source_analysis() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/cjson_intra_frontier.json"
        ))
        .unwrap();
        let s = serde_json::from_value(fixture["static_info"].clone()).unwrap();
        let d = serde_json::from_value(fixture["dynamic_info"].clone()).unwrap();
        let mut target = find_intraprocedural_branch_bottlenecks(&s, &d)
            .pop_min()
            .unwrap();
        let analysis = "Use mode 2 after initialization; pass a nonempty dictionary.";
        target.thought_of_cover_it = Some(analysis.into());
        let ctx = build_nearest_path_context(&target, &s, None, None);
        let prompt = build_driver_user_prompt(&target, &ctx, "fixture", &None, &None, &None, None);
        assert!(prompt.contains("Action: GenerateDriver"));
        assert!(prompt.contains("PickBranch source analysis"));
        assert!(prompt.contains(analysis));
        assert!(prompt.contains("Build on this analysis"));
        assert!(prompt.contains("Executable reference driver"));
        let refined = build_driver_user_prompt(
            &target,
            &ctx,
            "fixture",
            &Some("target miss".into()),
            &Some("previous driver".into()),
            &Some("previous thought".into()),
            None,
        );
        assert!(refined.contains("Action: RefineDriver"));
        assert!(refined.contains("target miss") && refined.contains("previous thought"));
    }

    #[tokio::test]
    async fn p1_fresh_session_only_for_explicit_resume_errors_and_shared_budget() {
        use crate::refiner::budget::{with_deadline, TargetDeadline};
        use crate::request::opencode::PermissionMode;
        use std::{os::unix::fs::PermissionsExt, time::Duration};
        for (message, fresh) in [
            ("SessionNotFoundError: session not found", true),
            ("invalid session id", true),
            ("OpenCode timed out while resuming session", false),
            ("429 rate limit: session not found", false),
            ("JSON response malformed", false),
            ("provider unavailable", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let calls = dir.path().join("calls");
            let bin = dir.path().join("mock.sh");
            let script = format!(
                r#"#!/bin/sh
echo call >> '{}'
case " $* " in
  *" --session "*) echo '{}' >&2; exit 1 ;;
esac
echo '{{"type":"text","sessionID":"new_session","part":{{"text":"{{\"driver\":\"ok\",\"thought\":\"ok\"}}"}}}}'
"#,
                calls.display(),
                message
            );
            std::fs::write(&bin, script).unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            let opts = OpenCodeOptions {
                executable: bin.to_string_lossy().into_owned(),
                model: None,
                working_dir: None,
                timeout_secs: 60,
                max_steps: 1,
                agent_name: "test".into(),
                agent_description: "test".into(),
                system_prompt: "system".into(),
                permission_mode: PermissionMode::ToolFree,
                mcp_command: None,
                session_id: None,
            };
            let mut session = Some("old_session".into());
            let result = with_deadline(
                TargetDeadline::after(Duration::from_secs(3)),
                run_with_session(opts.clone(), "prompt", &mut session),
            )
            .await;
            assert_eq!(result.is_ok(), fresh, "{message}");
            assert_eq!(
                std::fs::read_to_string(&calls).unwrap().lines().count(),
                if fresh { 2 } else { 1 }
            );
            assert_eq!(
                session.as_deref(),
                Some(if fresh { "new_session" } else { "old_session" })
            );
            // A stalled resume must be cancelled by the remaining fractional
            // budget, even though OpenCode's normal timeout is sixty seconds.
            std::fs::write(
                &bin,
                format!(
                    "#!/bin/sh\necho call >> '{}'\nexec sleep 5\n",
                    calls.display()
                ),
            )
            .unwrap();
            let before = std::fs::read_to_string(&calls).unwrap().lines().count();
            let result = with_deadline(
                TargetDeadline::after(Duration::from_millis(50)),
                run_with_session(opts, "prompt", &mut session),
            )
            .await;
            assert!(result.is_err());
            assert_eq!(
                std::fs::read_to_string(&calls).unwrap().lines().count(),
                before + 1
            );
        }
    }

    use crate::dynamic_analysis_helper::{
        find_intraprocedural_branch_bottlenecks, DynamicInfoForAnalysis,
    };

    #[test]
    fn cjson_jumps_123_124_do_not_describe_the_observed_nonnull_path_as_missing() {
        use crate::dynamic_analysis_helper::{
            find_intraprocedural_branch_bottlenecks, DynamicInfoForAnalysis, DynamicJumpInfo,
            InstrumentedFunction, InstrumentedJump,
        };
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("cJSON.c");
        std::fs::write(&source, "if (!item)\nif (!newitem)\n").unwrap();
        let mut s = StaticInfoFromInstrumentation::default();
        s.source_scope.source_roots.push(dir.path().into());
        s.funcs = vec![
            InstrumentedFunction::default(),
            InstrumentedFunction {
                name: "cJSON_Duplicate".into(),
                signature: "cJSON* cJSON_Duplicate(const cJSON*, int)".into(),
                func_index: 1,
                file_path: source.to_string_lossy().into_owned(),
                start_line: 1,
                end_line: 2,
                ..Default::default()
            },
        ];
        s.apis = vec![1];
        s.jumps.resize(125, InstrumentedJump::default());
        let mut d = DynamicInfoForAnalysis::default();
        for (id, line) in [(123, 1), (124, 2)] {
            s.jumps[id] = InstrumentedJump {
                jump_id: id,
                func_index: 1,
                line,
                jump_type: "br".into(),
                ..Default::default()
            };
            d.traces_for_function.entry(1).or_default().insert(
                &vec![DynamicJumpInfo {
                    jump_id: id,
                    jump_true_count: 1,
                    ..Default::default()
                }],
                1,
                1,
            );
        }
        s.refresh_observed_directions(&d);
        let mut targets = find_intraprocedural_branch_bottlenecks(&s, &d);
        assert_eq!(targets.len(), 2);
        while let Some(target) = targets.pop_min() {
            let context = build_nearest_path_context(&target, &s, None, None);
            let condition = &context.uncovered_branch_conditions[0];
            assert_eq!(condition.raw_direction, 0);
            assert_eq!(condition.source_direction, None);
            assert_eq!(condition.observed_directions, [1]);
            let prompt = format_branch_conditions(&context);
            assert!(prompt.contains("unobserved LLVM IR branch direction 0"));
            assert!(prompt.contains("observed LLVM IR directions [1]"));
            assert!(prompt.contains("source predicate polarity uncalibrated"));
            assert!(!prompt.contains("must take `false`"));
            assert!(!prompt.contains("calibrated source condition: false"));
        }
    }

    #[test]
    fn bundled_context_has_exact_condition_and_numbered_ten_line_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cJSON.c");
        let source = (1..=80)
            .map(|n| {
                if n == 35 {
                    "if (input[0] == '\\0')".to_string()
                } else {
                    format!("// source line {n}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, source).unwrap();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/cjson_intra_frontier.json"
        ))
        .unwrap();
        let mut s: StaticInfoFromInstrumentation =
            serde_json::from_value(fixture["static_info"].clone()).unwrap();
        let d: DynamicInfoForAnalysis =
            serde_json::from_value(fixture["dynamic_info"].clone()).unwrap();
        s.source_scope
            .source_roots
            .push(path.parent().unwrap().into());
        s.funcs[1].file_path = path.to_string_lossy().into_owned();
        s.funcs[1].end_line = 80;
        s.jumps[1].line = 35;
        s.jumps[1].branch_metadata.operand_origins =
            vec![crate::dynamic_analysis_helper::OperandOrigin {
                kind: "ArgumentField".into(),
                arg_index: Some(0),
                arg_name: Some("s".into()),
                field_name: Some("level".into()),
                offset: Some(4),
                confidence: "local_hint".into(),
                ..Default::default()
            }];
        s.refresh_observed_directions(&d);
        let mut heap = find_intraprocedural_branch_bottlenecks(&s, &d);
        let target = loop {
            let b = heap.pop_min().unwrap();
            if b.function.func_index == 1 {
                break b;
            }
        };
        let ctx = build_nearest_path_context(&target, &s, None, None);
        let condition = &ctx.uncovered_branch_conditions[0];
        assert_eq!(condition.line, 35);
        assert_eq!(condition.source_line, "if (input[0] == '\\0')");
        assert_eq!(condition.required_direction, "false");
        assert_eq!(condition.source_context.lines().count(), 21);
        assert!(condition.source_context.starts_with("   25 |"));
        assert!(condition
            .source_context
            .lines()
            .last()
            .unwrap()
            .starts_with("   45 |"));
        assert_eq!(ctx.target_function_preview.lines().count(), 35);
        let bundled = bundled_branch_context(&ctx);
        assert!(bundled.contains("unobserved LLVM IR branch direction 0 (false)"));
        assert!(bundled.contains("observed LLVM IR directions [1]"));
        assert!(bundled.contains("   25 | // source line 25"));
        assert!(bundled.contains("Target kind: intraprocedural_branch"));
        assert!(bundled.contains("first ~35 lines"));
        assert!(bundled.contains("Operand origin hints (local analysis)"));
        assert!(bundled.contains("ArgumentField") && bundled.contains("level"));
        // Clamp at file boundaries, without flipping or rewriting source text.
        s.jumps[1].line = 1;
        let early = build_nearest_path_context(&target, &s, None, None);
        assert_eq!(
            early.uncovered_branch_conditions[0]
                .source_context
                .lines()
                .count(),
            11
        );
        s.jumps[1].line = 80;
        let late = build_nearest_path_context(&target, &s, None, None);
        assert_eq!(
            late.uncovered_branch_conditions[0]
                .source_context
                .lines()
                .count(),
            11
        );
        s.funcs[1].file_path = "/missing/cJSON.c".into();
        let missing = build_nearest_path_context(&target, &s, None, None);
        assert!(missing.uncovered_branch_conditions[0]
            .source_context
            .is_empty());
    }

    #[test]
    fn pick_branch_budget_preserves_lower_configured_limits() {
        let opts = pick_branch_options("system".into(), None, None);
        let generation =
            OpenCodeOptions::agentic_readonly("generate", "desc", "system", None, None);
        assert_eq!(opts.max_steps, generation.max_steps.min(8));
        assert!(opts.max_steps <= 8);
    }

    fn mock_options(dir: &std::path::Path, script: &str) -> OpenCodeOptions {
        let bin = dir.join("run");
        std::fs::write(&bin, script).unwrap();
        let mut opts = OpenCodeOptions::agentic_readonly(
            "test-session",
            "desc",
            "system",
            Some(dir.into()),
            None,
        );
        // Invoke the interpreter directly to avoid ETXTBSY when other test
        // threads fork while the temporary script is being written.
        opts.executable = "/bin/bash".into();
        opts.permission_mode = crate::request::opencode::PermissionMode::ReadOnlyCodebase;
        opts
    }

    #[tokio::test]
    async fn session_id_propagates_through_generate_and_refine_retries() {
        let dir = tempfile::tempdir().unwrap();
        let opts = mock_options(
            dir.path(),
            r#"#!/bin/bash
set -eu
printf '%s\n' "$@" >> args
if [ -e generated ]; then
    case " $* " in *" --session ses_generated "*) ;; *) exit 3 ;; esac
else
    case " $* " in *" --session "*) exit 4 ;; esac
    touch generated
fi
echo '{"type":"text","sessionID":"ses_generated","part":{"text":"{\"driver\":\"int f(){}\",\"thought\":\"ok\"}"}}'
"#,
        );
        let mut session = None;
        run_with_session(opts.clone(), "GenerateDriver", &mut session)
            .await
            .unwrap();
        assert_eq!(session.as_deref(), Some("ses_generated"));
        run_with_session(opts.clone(), "RefineDriver", &mut session)
            .await
            .unwrap();
        run_with_session(opts, "RefineDriver again", &mut session)
            .await
            .unwrap();
        let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
        assert_eq!(args.lines().filter(|line| *line == "--session").count(), 2);
    }

    #[tokio::test]
    async fn failed_resume_falls_back_to_fresh_and_clears_stale_id() {
        let dir = tempfile::tempdir().unwrap();
        let opts = mock_options(
            dir.path(),
            r#"#!/bin/bash
set -eu
printf '%s\n' "$@" >> args
case " $* " in *" --session ses_expired "*) echo "Session not found: ses_expired" >&2; exit 3 ;; esac
echo '{"type":"text","sessionID":"ses_fresh","part":{"text":"{\"thought\":\"ok\"}"}}'
"#,
        );
        let mut session = Some("ses_expired".into());
        run_with_session(opts, "RefineDriver", &mut session)
            .await
            .unwrap();
        assert_eq!(session.as_deref(), Some("ses_fresh"));
        let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
        assert_eq!(
            args.lines().filter(|line| *line == "RefineDriver").count(),
            2
        );
        assert_eq!(args.lines().filter(|line| *line == "--session").count(), 1);
    }

    #[tokio::test]
    async fn failed_fresh_retry_does_not_retain_expired_session() {
        let dir = tempfile::tempdir().unwrap();
        let opts = mock_options(
            dir.path(),
            "#!/bin/bash\necho 'Session not found' >&2\nexit 3\n",
        );
        let mut session = Some("ses_expired".into());
        assert!(run_with_session(opts, "RefineDriver", &mut session)
            .await
            .is_err());
        assert!(session.is_none());
    }
    #[test]
    fn bundled_context_exposes_observed_summaries_when_present() {
        use crate::dynamic_analysis_helper::{BranchFrequencySummary, OperandSummary};
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/cjson_intra_frontier.json"
        ))
        .unwrap();
        let s = serde_json::from_value(fixture["static_info"].clone()).unwrap();
        let d = serde_json::from_value(fixture["dynamic_info"].clone()).unwrap();
        let target = find_intraprocedural_branch_bottlenecks(&s, &d)
            .pop_min()
            .unwrap();
        let mut ctx = build_nearest_path_context(&target, &s, None, None);
        ctx.branch_frequencies.insert(
            7,
            BranchFrequencySummary {
                execution_count: 1000,
                ..Default::default()
            },
        );
        ctx.operand_summaries.insert(
            7,
            std::collections::HashMap::from([(
                0,
                OperandSummary {
                    kind: "pointer".into(),
                    null_count: 42,
                    ..Default::default()
                },
            )]),
        );
        let text = bundled_branch_context(&ctx);
        assert!(text.contains("\"execution_count\":1000"));
        assert!(text.contains("\"null_count\":42"));
    }
}
