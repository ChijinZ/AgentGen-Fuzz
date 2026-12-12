use super::state_cache::SnapshotCache;
use std::{
    io::{BufRead, Write},
    sync::{Arc, Mutex},
};

use eyre::{eyre, Result};
use serde_json::{json, Value};

use super::{
    analysis::{CoverageEvidenceQuery, LoadedTargetState},
    verify::{verify_driver_source_with_mode, VerificationMode},
};

pub fn verification_mode(args: &Value) -> Result<VerificationMode> {
    match args.get("mode") {
        None => Ok(VerificationMode::CompileOnly),
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|_| eyre!("`mode` must be \"compile_only\" or \"full\"")),
    }
}

/// Pluggable backend for MCP tool execution (allows unit testing without disk fixtures).
pub trait McpToolBackend {
    fn allow_verify(&self) -> bool;
    fn call_tool(&self, name: &str, args: &Value) -> Result<Value>;
}

/// Real backend backed by `LoadedTargetState` and `verify_driver_source`.
pub struct TargetMcpBackend {
    cache: Mutex<Option<SnapshotCache<Arc<LoadedTargetState>>>>,
    pub target: String,
    pub allow_verify: bool,
}

impl TargetMcpBackend {
    pub fn new(target: impl Into<String>, allow_verify: bool) -> Self {
        Self {
            cache: Mutex::new(None),
            target: target.into(),
            allow_verify,
        }
    }
}

impl TargetMcpBackend {
    fn state(&self) -> Result<Arc<LoadedTargetState>> {
        let mut guard = self
            .cache
            .lock()
            .map_err(|_| eyre!("MCP cache lock poisoned"))?;
        if guard.as_ref().is_none_or(|c| c.target != self.target) {
            let (_, misc) = LoadedTargetState::load_build(&self.target)?;
            *guard = Some(SnapshotCache::new(self.target.clone(), misc));
        }
        Ok(Arc::clone(guard.as_mut().unwrap().get(|| {
            LoadedTargetState::load(&self.target).map(Arc::new)
        })?))
    }
}

impl McpToolBackend for TargetMcpBackend {
    fn allow_verify(&self) -> bool {
        self.allow_verify
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value> {
        match name {
            "identify_bottleneck_branches" => {
                let state = self.state()?;
                let max_remaining_jumps = args.get("max_remaining_jumps").and_then(|v| v.as_u64());
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.clamp(1, 50) as usize)
                    .unwrap_or(10);
                let include_covered = args
                    .get("include_covered")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let items = state.identify_bottlenecks_with_options(
                    max_remaining_jumps,
                    limit,
                    include_covered,
                )?;
                Ok(serde_json::to_value(items)?)
            }
            "find_nearest_path" => {
                let state = self.state()?;
                let func_index = args
                    .get("func_index")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize);
                let query = args.get("query").and_then(|v| v.as_str());
                let jump_id = args
                    .get("jump_id")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize);
                let arm_id = args
                    .get("arm_id")
                    .and_then(|v| v.as_u64())
                    .map(u32::try_from)
                    .transpose()?;
                let ctx = state.find_nearest_path_for_arm(func_index, query, jump_id, arm_id)?;
                Ok(serde_json::to_value(ctx)?)
            }
            "query_call_context" => {
                let state = self.state()?;
                let func_index = args
                    .get("func_index")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize);
                let query = args.get("query").and_then(|v| v.as_str());
                let max_neighbors = args
                    .get("max_neighbors")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.clamp(1, 50) as usize)
                    .unwrap_or(15);
                let ctx = state.query_call_context(func_index, query, max_neighbors)?;
                Ok(serde_json::to_value(ctx)?)
            }
            "query_api_gadgets" => {
                let state = self.state()?;
                let filter = args.get("filter").and_then(|v| v.as_str());
                let only_uncovered = args
                    .get("only_uncovered")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.clamp(1, 200) as usize)
                    .unwrap_or(50);
                let apis = state.query_api_gadgets(filter, only_uncovered, limit);
                Ok(serde_json::to_value(apis)?)
            }
            "get_coverage_summary" => {
                let state = self.state()?;
                Ok(serde_json::to_value(state.coverage_summary())?)
            }
            "get_coverage_evidence" => {
                let state = self.state()?;
                let query: CoverageEvidenceQuery = serde_json::from_value(args.clone())?;
                state.get_coverage_evidence(&query)
            }
            "get_instrumentation_status" => {
                let state = self.state()?;
                Ok(state.get_instrumentation_status())
            }
            "verify_driver_usability" => {
                if !self.allow_verify {
                    return Err(eyre!(
                        "verify_driver_usability is disabled (start MCP server with --allow-verify)"
                    ));
                }
                let code = args
                    .get("driver_code")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| eyre!("Missing required string parameter `driver_code`"))?;
                let check_new_coverage = args
                    .get("check_new_coverage")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mode = verification_mode(args)?;
                let report =
                    verify_driver_source_with_mode(&self.target, code, check_new_coverage, mode)?;
                Ok(serde_json::to_value(report)?)
            }
            other => Err(eyre!("Unknown AgentGen MCP tool: {}", other)),
        }
    }
}

pub fn list_tools_schema(allow_verify: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "identify_bottleneck_branches",
            "description": "Retrieve ranked uncovered bottleneck functions/branches from AgentGen's static+dynamic path-aware analysis (Algorithm 1: ordered by entry distance, remaining jumps, and coverage gain).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_covered": {
                        "type": "boolean", "default": false,
                        "description": "Include historical covered and unknown candidates; default returns only currently_uncovered in the loaded snapshot."
                    },
                    "max_remaining_jumps": {
                        "type": "integer",
                        "description": "Optional upper bound on remaining uncovered branch jumps."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of ranked bottleneck candidates to return (1-50, default 10)."
                    }
                }
            }
        }),
        json!({
            "name": "find_nearest_path",
            "description": "Retrieve the nearest matched path prefix (pi_ref), remaining uncovered branch conditions Delta(d_ref, pi_b), call chain from LLVMFuzzerTestOneInput, and executable reference driver (d_ref) for a bottleneck function, with observed hit frequencies, content-hash input provenance and bounded operand summaries when available.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "func_index": {
                        "type": "integer",
                        "description": "Instrumented function index of the target bottleneck."
                    },
                    "jump_id": {
                        "type": "integer",
                        "description": "Optional exact branch ID when a function has several frontier targets."
                    },
                    "arm_id": {"type": "integer", "minimum": 0, "description": "Select a typed switch case/default arm within jump_id."},
                    "query": {
                        "type": "string",
                        "description": "Function name or signature substring if func_index is unknown."
                    }
                }
            }
        }),
        json!({
            "name": "query_call_context",
            "description": "Inspect direct callers/callees, callsites and control dependencies, graded indirect candidates, API execution observations, and source code. Function observations do not confirm an indirect callsite.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "func_index": {
                        "type": "integer",
                        "description": "Instrumented function index."
                    },
                    "query": {
                        "type": "string",
                        "description": "Function name or signature substring."
                    },
                    "max_neighbors": {
                        "type": "integer",
                        "description": "Max callers/callees to return (default 15)."
                    }
                }
            }
        }),
        json!({
            "name": "query_api_gadgets",
            "description": "List exported public library APIs (gadgets) with signatures and optional coverage status.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": {
                        "type": "string",
                        "description": "Case-insensitive substring filter on API name or signature."
                    },
                    "only_uncovered": {
                        "type": "boolean",
                        "description": "If true, only return APIs not yet covered by existing drivers."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max APIs to return (default 50)."
                    }
                }
            }
        }),
        json!({
            "name": "get_coverage_evidence",
            "description": "Read static IR metadata and current aggregate dynamic evidence for a function, jump or source location. Reports all matching jumps, raw hit frequencies, content-hash input provenance, optional bounded operand distributions, unknown observations and snapshot identity.",
            "annotations": {"readOnlyHint": true},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "func_index": {"type": "integer"},
                    "query": {"type": "string", "description": "Function name/signature substring."},
                    "jump_id": {"type": "integer"},
                    "file_path": {"type": "string", "description": "Exact source path from staticinfo."},
                    "line": {"type": "integer"},
                    "col": {"type": "integer"},
                    "arm_id": {"type": "integer", "minimum": 0, "description": "Per-jump typed arm ID, including switch case/default."},
                    "direction": {"type": "integer", "description": "Raw LLVM direction; for typed switches use arm_id to distinguish case -1 from default."}
                }
            }
        }),
        json!({
            "name": "get_instrumentation_status",
            "description": "Read instrumentation pass/schema/runtime ABI versions, declared capabilities, snapshot status, stage ROI ledgers and per-round budget decisions. Legacy protocol fields are unknown.",
            "annotations": {"readOnlyHint": true},
            "inputSchema": {"type": "object", "properties": {}}
        }),
        json!({
            "name": "get_coverage_summary",
            "description": "Get overall branch coverage, API coverage, instrumented function coverage, bottleneck count, independent API/Inter/Intra ROI ledgers and round budget decisions for the current target.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
    ];

    if allow_verify {
        tools.push(json!({
            "name": "verify_driver_usability",
            "description": "Check candidate C/C++ drivers. compile_only (default) checks escapes, syntax/types and library linking without execution (typically 1-2s). full also runs sanitizer/fuzz checks and optional coverage.",
            "inputSchema": {
                "type": "object",
                "required": ["driver_code"],
                "properties": {
                    "driver_code": {
                        "type": "string",
                        "description": "Complete C/C++ fuzz driver source containing LLVMFuzzerTestOneInput."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["compile_only", "full"],
                        "default": "compile_only",
                        "description": "compile_only never executes the candidate; full includes runtime and fuzz verification."
                    },
                    "check_new_coverage": {
                        "type": "boolean",
                        "description": "Whether to also check if the driver increases branch coverage over the persisted observer (default false)."
                    }
                }
            }
        }));
    }

    tools
}

/// Handle a single JSON-RPC 2.0 request. Returns `None` for notifications (no `id`).
pub fn handle_jsonrpc_message<B: McpToolBackend>(msg: &Value, backend: &B) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = match msg.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            return id.map(|req_id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32600, "message": "Invalid Request: missing method" }
                })
            });
        }
    };

    // Notifications have no id and expect no response.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let req_id = id.unwrap();

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "agentgen",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": list_tools_schema(backend.allow_verify())
            }
        }),
        "tools/call" => {
            let params = msg.get("params").unwrap_or(&Value::Null);
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            match backend.call_tool(tool_name, args) {
                Ok(data) => {
                    let text =
                        serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    })
                }
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("Error: {}", err) }],
                        "isError": true
                    }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {}", other)
            }
        }),
    };

    Some(response)
}

/// Run the newline-delimited JSON-RPC 2.0 MCP server loop over arbitrary reader/writer streams.
pub fn serve_stdio_loop<R: BufRead, W: Write, B: McpToolBackend>(
    reader: R,
    mut writer: W,
    backend: &B,
) -> Result<()> {
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                });
                writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                writer.flush()?;
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc_message(&msg, backend) {
            writeln!(writer, "{}", serde_json::to_string(&resp)?)?;
            writer.flush()?;
        }
    }
    Ok(())
}
