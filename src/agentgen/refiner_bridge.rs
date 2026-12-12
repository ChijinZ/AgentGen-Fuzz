use std::{io::Write, path::PathBuf};

use log::{error, info, warn};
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
            run_opencode, OpenCodeOptions,
        },
    },
};

use super::analysis::build_nearest_path_context;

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
                "- jump_id={} line={} (must take `{}`): {}",
                b.jump_id,
                b.line,
                b.required_direction,
                if b.source_line.is_empty() {
                    "<source unavailable>"
                } else {
                    b.source_line.as_str()
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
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
         Your FINAL reply MUST be a single JSON object with exactly two fields:\n\
         {{\"is_easy\": true/false, \"thought\": \"concise technical reasoning\"}}\n\
         Do not wrap with extra commentary outside the JSON.",
        project = project_name
    );

    let branch_text = format_branch_conditions(&ctx);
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

    let _ = writeln!(
        prompt_record_file,
        "[{}][opencode:pick_branch] request:\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        user_prompt
    );

    let opts = OpenCodeOptions::agentic_readonly(
        "agentgen-pick-branch",
        "AgentGen bottleneck feasibility evaluator",
        system_prompt,
        workspace_dir,
        mcp_cmd,
    );
    let resp = run_opencode(&opts, &user_prompt)
        .await
        .map_err(|e| RefineError::OpenAI(format!("OpenCode pick_branch failed: {}", e)))?;

    let _ = writeln!(
        prompt_record_file,
        "[{}][opencode:pick_branch] response (tools={:?}, {:.1}s):\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        resp.tool_calls,
        resp.elapsed_secs,
        resp.text
    );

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
         the remaining uncovered branch conditions Delta(d_ref, pi_b) and reaches the target bottleneck function.\n\n\
         Rules:\n\
         1. Preserve the working API invocation order, initialization logic, headers, and resource cleanup of `d_ref`.\n\
         2. Make focused, local edits that satisfy the blocking branch conditions.\n\
         3. You have read-only access to the target library source/headers (`read`/`grep`/`glob`/`list`) and \
            AgentGen MCP tools (`query_call_context`, `query_api_gadgets`, `find_nearest_path`, and optionally `verify_driver_usability`).\n\
         4. Do NOT edit target library files. Output the complete C/C++ fuzz driver containing `LLVMFuzzerTestOneInput`.\n\
         5. Release all allocated resources before returning (no memory/FD leaks, no UB/ASAN errors).\n\
         6. Step budget discipline: use at most 4-6 focused tool calls to verify exact types/constants/call sites, \
            and ALWAYS stop calling tools early enough to emit your final JSON response before hitting the step limit.\n\
         7. Your FINAL reply MUST be a single valid JSON object with exact keys:\n\
            {{\"driver\": \"<complete C/C++ driver source>\", \"thought\": \"<concise explanation of the revision>\"}}\n\n\
         Exported `{project}` APIs (summary):\n{apis}",
        project = project_name,
        apis = apis_preview
    );

    let branch_text = format_branch_conditions(&ctx);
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

    let _ = writeln!(
        prompt_record_file,
        "[{}][opencode:driver_gen] request:\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        user_prompt
    )
    .map_err(|e| error!("fail to write opencode prompt to file: {:?}", e));

    let opts = OpenCodeOptions::agentic_readonly(
        "agentgen-driver-refiner",
        "AgentGen path-aware fuzz driver synthesis and refinement agent",
        system_prompt,
        workspace_dir,
        mcp_cmd,
    );

    let resp = run_opencode(&opts, &user_prompt)
        .await
        .map_err(|e| RefineError::OpenAI(format!("OpenCode driver generation failed: {}", e)))?;

    let _ = writeln!(
        prompt_record_file,
        "[{}][opencode:driver_gen] response (tools={:?}, {:.1}s):\n{}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        resp.tool_calls,
        resp.elapsed_secs,
        resp.text
    )
    .map_err(|e| error!("fail to write opencode response to file: {:?}", e));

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
