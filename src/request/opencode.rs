use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use async_openai::types::{
    ChatCompletionRequestAssistantMessageContent, ChatCompletionRequestMessage,
    ChatCompletionRequestSystemMessageContent, ChatCompletionRequestUserMessageContent,
    CreateChatCompletionRequest, CreateChatCompletionRequestArgs, CreateChatCompletionResponse,
    ResponseFormat,
};
use eyre::{eyre, Result};
use log::{debug, info, warn};
use serde_json::{json, Value};
use tokio::process::Command;

use crate::{config, program::Program};

use super::{openai::strip_code_wrapper, prompt::PromptKind, Handler};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionMode {
    /// No tools allowed; isolated temp directory; single step.
    ToolFree,
    /// Read-only codebase inspection (read/grep/glob/list) without MCP tools.
    ReadOnlyCodebase,
    /// Read-only codebase inspection plus AgentGen MCP analysis/verification tools.
    ReadOnlyWithMcp,
}

impl PermissionMode {
    pub fn from_env_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "tool_free" | "tool-free" | "none" => Self::ToolFree,
            "readonly" | "read_only" | "read-only" => Self::ReadOnlyCodebase,
            _ => Self::ReadOnlyWithMcp,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OpenCodeOptions {
    pub executable: String,
    pub model: Option<String>,
    pub working_dir: Option<PathBuf>,
    pub timeout_secs: u64,
    pub max_steps: u32,
    pub agent_name: String,
    pub agent_description: String,
    pub system_prompt: String,
    pub permission_mode: PermissionMode,
    pub mcp_command: Option<Vec<String>>,
    pub session_id: Option<String>,
}

impl OpenCodeOptions {
    pub fn tool_free(agent_name: impl Into<String>, system_prompt: impl Into<String>) -> Self {
        Self {
            executable: config::get_opencode_bin(),
            model: config::get_opencode_model(),
            working_dir: None,
            timeout_secs: config::get_opencode_timeout_secs(),
            max_steps: 1,
            agent_name: agent_name.into(),
            agent_description: "AgentGen tool-free OpenCode completion agent".to_string(),
            system_prompt: system_prompt.into(),
            permission_mode: PermissionMode::ToolFree,
            mcp_command: None,
            session_id: None,
        }
    }

    pub fn agentic_readonly(
        agent_name: impl Into<String>,
        agent_description: impl Into<String>,
        system_prompt: impl Into<String>,
        working_dir: Option<PathBuf>,
        mcp_command: Option<Vec<String>>,
    ) -> Self {
        let configured_mode = PermissionMode::from_env_str(&config::get_opencode_permission_mode());
        let permission_mode = match configured_mode {
            PermissionMode::ToolFree => PermissionMode::ToolFree,
            PermissionMode::ReadOnlyCodebase => PermissionMode::ReadOnlyCodebase,
            PermissionMode::ReadOnlyWithMcp => {
                if mcp_command.is_some() {
                    PermissionMode::ReadOnlyWithMcp
                } else {
                    PermissionMode::ReadOnlyCodebase
                }
            }
        };
        let max_steps = if permission_mode == PermissionMode::ToolFree {
            1
        } else {
            config::get_opencode_max_steps().max(2)
        };
        Self {
            executable: config::get_opencode_bin(),
            model: config::get_opencode_model(),
            working_dir,
            timeout_secs: config::get_opencode_timeout_secs(),
            max_steps,
            agent_name: agent_name.into(),
            agent_description: agent_description.into(),
            system_prompt: system_prompt.into(),
            permission_mode,
            mcp_command,
            session_id: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct OpenCodeResponse {
    pub text: String,
    pub session_id: Option<String>,
    pub tool_calls: Vec<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub elapsed_secs: f64,
}

/// Build the `OPENCODE_CONFIG_CONTENT` JSON object for an isolated, permission-scoped run.
pub fn build_opencode_config_json(options: &OpenCodeOptions) -> Value {
    let permissions = match options.permission_mode {
        PermissionMode::ToolFree => json!({
            "*": "deny"
        }),
        PermissionMode::ReadOnlyCodebase => json!({
            "*": "deny",
            "read": "allow",
            "grep": "allow",
            "glob": "allow",
            "list": "allow"
        }),
        PermissionMode::ReadOnlyWithMcp => json!({
            "*": "deny",
            "read": "allow",
            "grep": "allow",
            "glob": "allow",
            "list": "allow",
            "agentgen_*": "allow"
        }),
    };

    let mut root = json!({
        "share": "disabled",
        "agent": {
            &options.agent_name: {
                "mode": "primary",
                "description": options.agent_description,
                "prompt": options.system_prompt,
                "permission": permissions,
                "steps": options.max_steps
            }
        }
    });

    if options.permission_mode == PermissionMode::ReadOnlyWithMcp {
        if let Some(cmd) = &options.mcp_command {
            if !cmd.is_empty() {
                root["mcp"] = json!({
                    "agentgen": {
                        "type": "local",
                        "command": cmd,
                        "enabled": true
                    }
                });
            }
        }
    }

    root
}

/// Parse JSONL event stream emitted by `opencode run --format json`.
pub fn parse_opencode_events(stdout: &str, expect_tool_free: bool) -> Result<OpenCodeResponse> {
    let mut replies: Vec<String> = Vec::new();
    let mut tool_calls: Vec<String> = Vec::new();
    let mut session_id: Option<String> = None;
    let mut input_tokens: u64 = 0;
    let mut output_tokens: u64 = 0;
    let mut saw_step_finish = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let event: Value = serde_json::from_str(line)
            .map_err(|e| eyre!("Invalid JSON event from opencode: {} (line: {})", e, line))?;

        if session_id.is_none() {
            if let Some(sid) = event
                .get("sessionID")
                .or_else(|| event.get("sessionId"))
                .and_then(|v| v.as_str())
            {
                session_id = Some(sid.to_string());
            }
        }

        let kind = event
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| eyre!("Missing `type` field in opencode event: {}", line))?;

        match kind {
            "error" => {
                let detail = event
                    .get("error")
                    .or_else(|| event.get("message"))
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| line.to_string());
                return Err(eyre!("OpenCode returned error event: {}", detail));
            }
            "tool_use" => {
                let tool_name = event
                    .pointer("/part/tool")
                    .or_else(|| event.pointer("/part/name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                if expect_tool_free {
                    return Err(eyre!(
                        "Unexpected tool call `{}` from tool-free OpenCode agent",
                        tool_name
                    ));
                }
                tool_calls.push(tool_name);
            }
            "text" => {
                if let Some(text) = event.pointer("/part/text").and_then(|v| v.as_str()) {
                    if !text.is_empty() {
                        replies.push(text.to_string());
                    }
                }
            }
            "step_finish" => {
                saw_step_finish = true;
                if let Some(inp) = event.pointer("/part/tokens/input").and_then(|v| v.as_u64()) {
                    input_tokens = input_tokens.saturating_add(inp);
                }
                if let Some(out) = event
                    .pointer("/part/tokens/output")
                    .and_then(|v| v.as_u64())
                {
                    output_tokens = output_tokens.saturating_add(out);
                }
            }
            _ => {}
        }
    }

    if replies.is_empty() && !saw_step_finish {
        return Err(eyre!("OpenCode produced no text reply"));
    }
    if !saw_step_finish {
        warn!("OpenCode stream ended without step_finish event; using collected text");
    }

    Ok(OpenCodeResponse {
        text: replies.last().cloned().unwrap_or_default().trim().to_string(),
        session_id,
        tool_calls,
        input_tokens,
        output_tokens,
        elapsed_secs: 0.0,
    })
}

/// Extract a JSON object/array from an OpenCode reply that may wrap JSON in markdown fences or prose.
pub fn extract_json_payload(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Direct JSON parse
    if serde_json::from_str::<Value>(trimmed).is_ok() {
        return Some(trimmed.to_string());
    }

    // 2. Fenced ```json ... ``` or ``` ... ``` block (prefer last valid JSON block)
    let mut fence_candidates: Vec<&str> = Vec::new();
    let mut rest = trimmed;
    while let Some(start) = rest.find("```") {
        let after_start = &rest[start + 3..];
        let after_lang = if let Some(nl) = after_start.find('\n') {
            &after_start[nl + 1..]
        } else {
            break;
        };
        if let Some(end) = after_lang.find("```") {
            fence_candidates.push(after_lang[..end].trim());
            rest = &after_lang[end + 3..];
        } else {
            break;
        }
    }
    for cand in fence_candidates.into_iter().rev() {
        if serde_json::from_str::<Value>(cand).is_ok() {
            return Some(cand.to_string());
        }
    }

    // 3. Scan for the last balanced `{ ... }` JSON object
    let bytes = trimmed.as_bytes();
    let mut best: Option<&str> = None;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut depth: i32 = 0;
            let mut in_str = false;
            let mut escape = false;
            let mut j = i;
            while j < bytes.len() {
                let c = bytes[j];
                if in_str {
                    if escape {
                        escape = false;
                    } else if c == b'\\' {
                        escape = true;
                    } else if c == b'"' {
                        in_str = false;
                    }
                } else {
                    match c {
                        b'"' => in_str = true,
                        b'{' => depth += 1,
                        b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                let slice = &trimmed[i..=j];
                                if serde_json::from_str::<Value>(slice).is_ok() {
                                    best = Some(slice);
                                }
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                j += 1;
            }
        }
        i += 1;
    }

    best.map(|s| s.to_string())
}

/// Locate the `agentgen_tool` executable to launch as a local MCP server for OpenCode.
pub fn resolve_agentgen_mcp_command(target: &str, allow_verify: bool) -> Option<Vec<String>> {
    let bin = config::get_opencode_mcp_bin().or_else(|| {
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("agentgen_tool")))
            .filter(|p| p.exists())
            .map(|p| p.to_string_lossy().to_string())
    })?;

    let mut cmd = vec![
        bin,
        "mcp".to_string(),
        "--target".to_string(),
        target.to_string(),
    ];
    if let Ok(cwd) = std::env::current_dir() {
        cmd.push("--project-root".to_string());
        cmd.push(cwd.to_string_lossy().to_string());
    }
    if allow_verify {
        cmd.push("--allow-verify".to_string());
    }
    Some(cmd)
}

/// Execute `opencode run` with the given options and user prompt.
pub async fn run_opencode(options: &OpenCodeOptions, user_prompt: &str) -> Result<OpenCodeResponse> {
    let start = Instant::now();
    let config_json = build_opencode_config_json(options);
    let config_str = serde_json::to_string(&config_json)?;

    // For ToolFree mode or when no working_dir is provided, run inside a clean temp directory
    // so OpenCode does not inherit repository instructions or unrelated files.
    let temp_dir_guard;
    let effective_cwd: PathBuf = if options.permission_mode == PermissionMode::ToolFree
        || options.working_dir.is_none()
    {
        let td = tempfile::Builder::new().prefix("agentgen-opencode-").tempdir()?;
        let p = td.path().to_path_buf();
        temp_dir_guard = Some(td);
        p
    } else {
        temp_dir_guard = None;
        options.working_dir.clone().unwrap()
    };

    let mut cmd = Command::new(&options.executable);
    cmd.arg("run")
        .arg("--pure")
        .arg("--format")
        .arg("json")
        .arg("--agent")
        .arg(&options.agent_name);

    if let Some(model) = &options.model {
        if !model.trim().is_empty() && model != "opencode-default" {
            cmd.arg("--model").arg(model);
        }
    }
    if let Some(sid) = &options.session_id {
        if !sid.trim().is_empty() {
            cmd.arg("--session").arg(sid);
        }
    }
    cmd.arg(user_prompt);

    cmd.current_dir(&effective_cwd)
        .env("PWD", &effective_cwd)
        .env("OPENCODE_CONFIG_CONTENT", config_str)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    debug!(
        "Launching opencode agent={} mode={:?} cwd={:?} timeout={}s",
        options.agent_name, options.permission_mode, effective_cwd, options.timeout_secs
    );

    let child = cmd.spawn().map_err(|e| {
        eyre!(
            "Failed to spawn OpenCode executable `{}`: {}",
            options.executable,
            e
        )
    })?;

    let timeout = Duration::from_secs(options.timeout_secs.max(10));
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| eyre!("OpenCode timed out after {}s", options.timeout_secs))?
        .map_err(|e| eyre!("Failed waiting for OpenCode process: {}", e))?;

    // Keep temp_dir_guard alive until process exits.
    drop(temp_dir_guard);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !output.status.success() {
        return Err(eyre!(
            "OpenCode exited with status {:?}. stderr: {}",
            output.status.code(),
            stderr.chars().take(1000).collect::<String>()
        ));
    }
    if stderr.to_ascii_lowercase().contains("falling back") {
        return Err(eyre!(
            "OpenCode could not select agent `{}`. stderr: {}",
            options.agent_name,
            stderr.chars().take(500).collect::<String>()
        ));
    }

    let mut resp = parse_opencode_events(&stdout, options.permission_mode == PermissionMode::ToolFree)?;
    resp.elapsed_secs = start.elapsed().as_secs_f64();
    info!(
        "OpenCode agent={} finished in {:.1}s (tools={}, in_tok={}, out_tok={})",
        options.agent_name,
        resp.elapsed_secs,
        resp.tool_calls.len(),
        resp.input_tokens,
        resp.output_tokens
    );
    Ok(resp)
}

/// Quick connectivity check for OpenCode during `refiner` startup.
pub async fn check_opencode_connection() -> Result<OpenCodeResponse> {
    let mut opts = OpenCodeOptions::tool_free(
        "agentgen-healthcheck",
        "You are a connectivity probe. Reply with exact JSON: {\"status\":\"ok\"}. No markdown.",
    );
    opts.timeout_secs = opts.timeout_secs.min(90);
    run_opencode(&opts, "Respond with {\"status\":\"ok\"}.").await
}

fn extract_messages_for_opencode(msgs: &[ChatCompletionRequestMessage]) -> (String, String) {
    let mut system_parts: Vec<String> = Vec::new();
    let mut user_parts: Vec<String> = Vec::new();

    for msg in msgs {
        match msg {
            ChatCompletionRequestMessage::System(s) => match &s.content {
                ChatCompletionRequestSystemMessageContent::Text(t) => system_parts.push(t.clone()),
                ChatCompletionRequestSystemMessageContent::Array(arr) => {
                    for part in arr {
                        let async_openai::types::ChatCompletionRequestSystemMessageContentPart::Text(t) = part;
                        system_parts.push(t.text.clone());
                    }
                }
            },
            ChatCompletionRequestMessage::User(u) => match &u.content {
                ChatCompletionRequestUserMessageContent::Text(t) => user_parts.push(t.clone()),
                ChatCompletionRequestUserMessageContent::Array(arr) => {
                    for part in arr {
                        if let async_openai::types::ChatCompletionRequestUserMessageContentPart::Text(t) = part {
                            user_parts.push(t.text.clone());
                        }
                    }
                }
            },
            ChatCompletionRequestMessage::Assistant(a) => {
                if let Some(content) = &a.content {
                    match content {
                        ChatCompletionRequestAssistantMessageContent::Text(t) => {
                            user_parts.push(format!("[Previous Assistant Reply]\n{}", t));
                        }
                        ChatCompletionRequestAssistantMessageContent::Array(arr) => {
                            for part in arr {
                                if let async_openai::types::ChatCompletionRequestAssistantMessageContentPart::Text(t) = part {
                                    user_parts.push(format!("[Previous Assistant Reply]\n{}", t.text));
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let system = if system_parts.is_empty() {
        "You are a helpful C/C++ fuzzing expert.".to_string()
    } else {
        system_parts.join("\n\n")
    };
    let user = if user_parts.is_empty() {
        "Follow the system instructions above and provide your exact response.".to_string()
    } else {
        user_parts.join("\n\n")
    };
    (system, user)
}

/// Create a compatible `CreateChatCompletionRequest` for the unified `request` layer.
pub fn create_chat_request(
    model_name: String,
    msgs: Vec<ChatCompletionRequestMessage>,
    stop: Option<String>,
    response_format: Option<ResponseFormat>,
) -> Result<CreateChatCompletionRequest> {
    let mut binding = CreateChatCompletionRequestArgs::default();
    let mut request = binding.model(model_name).messages(msgs).n(1).stream(false);
    if let Some(format) = response_format {
        request = request.response_format(format);
    }
    if let Some(stop) = stop {
        request = request.stop(stop);
    }
    Ok(request.build()?)
}

/// Execute a `CreateChatCompletionRequest` via OpenCode (tool-free completion mode)
/// and synthesize an OpenAI-compatible `CreateChatCompletionResponse`.
pub async fn get_chat_response(
    request: CreateChatCompletionRequest,
) -> Result<CreateChatCompletionResponse> {
    let (system_prompt, user_prompt) = extract_messages_for_opencode(&request.messages);
    let mut opts = OpenCodeOptions::tool_free("agentgen-chat", system_prompt);
    if !request.model.trim().is_empty() && request.model != "opencode-default" {
        opts.model = Some(request.model.clone());
    }

    let resp = run_opencode(&opts, &user_prompt).await?;
    let now = chrono::Utc::now().timestamp() as u32;
    let payload = json!({
        "id": format!("opencode-{}", resp.session_id.as_deref().unwrap_or("run")),
        "object": "chat.completion",
        "created": now,
        "model": opts.model.unwrap_or_else(|| "opencode-default".to_string()),
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": resp.text
                },
                "finish_reason": "stop"
            }
        ],
        "usage": {
            "prompt_tokens": resp.input_tokens as u32,
            "completion_tokens": resp.output_tokens as u32,
            "total_tokens": (resp.input_tokens + resp.output_tokens) as u32
        }
    });
    let compat: CreateChatCompletionResponse = serde_json::from_value(payload)?;
    Ok(compat)
}

pub struct OpenCodeHandler {
    rt: tokio::runtime::Runtime,
}

impl Default for OpenCodeHandler {
    fn default() -> Self {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|_| panic!("Unable to build OpenCode tokio runtime."));
        Self { rt }
    }
}

impl Handler for OpenCodeHandler {
    fn generate_by_str(&self, _prefix: &str) -> eyre::Result<Vec<Program>> {
        unimplemented!("deprecated since no usage")
    }

    fn generate(&self, prompt: &super::prompt::Prompt) -> eyre::Result<Vec<Program>> {
        let chat_msgs = prompt.to_chatgpt_message();
        let model = config::get_opencode_model().unwrap_or_else(|| "opencode-default".to_string());
        let req = create_chat_request(model, chat_msgs, None, None)?;
        let resp = self.rt.block_on(get_chat_response(req))?;
        let mut programs = Vec::new();
        for choice in resp.choices {
            let content = strip_code_wrapper(&choice.message.content.unwrap_or_default());
            let mut program = Program::new(&content);
            program.combination = prompt.get_combination()?;
            programs.push(program);
        }
        Ok(programs)
    }

    fn infill_by_str(&self, _prefix: &str, _suffix: &str) -> eyre::Result<Vec<String>> {
        unimplemented!("OpenCode does not support legacy completion infill API")
    }

    fn infill(&self, prompt: &super::prompt::Prompt) -> eyre::Result<Vec<String>> {
        let chat_msgs = prompt.to_chatgpt_message();
        let stop = if let PromptKind::Infill(_, suffix) = &prompt.kind {
            suffix.get(..10).map(|s| s.to_string())
        } else {
            None
        };
        let model = config::get_opencode_model().unwrap_or_else(|| "opencode-default".to_string());
        let req = create_chat_request(model, chat_msgs, stop, None)?;
        let resp = self.rt.block_on(get_chat_response(req))?;
        Ok(resp
            .choices
            .into_iter()
            .map(|c| strip_code_wrapper(&c.message.content.unwrap_or_default()))
            .collect())
    }
}

/// Resolve the best read-only codebase directory for OpenCode to inspect a target library.
pub fn resolve_target_workspace_dir(build_dir: &Path) -> Option<PathBuf> {
    if let Ok(override_dir) = std::env::var("OPENCODE_WORKSPACE_DIR") {
        let p = PathBuf::from(override_dir);
        if p.is_dir() {
            return Some(p);
        }
    }
    let src_dir = build_dir.join("src");
    if src_dir.is_dir() {
        return Some(src_dir);
    }
    if build_dir.is_dir() {
        return Some(build_dir.to_path_buf());
    }
    None
}
