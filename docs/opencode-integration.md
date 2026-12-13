# OpenCode integration

Refiner can use OpenCode to inspect library source and propose drivers.
The local `agentgen_tool` server gives OpenCode access to AgentGen-Fuzz's
coverage analysis and optional compilation checks. For the end-to-end
design, see [AgentGen-Fuzz technical design](technique_details.md).

## Use OpenCode with Refiner

Follow the [native build instructions](../README.md#build-from-source) to build the tools,
prepare the library, and pass your existing drivers to Refiner.
Set `PROVIDER=opencode` to select OpenCode. Refiner looks for
`agentgen_tool` next to its own binary.

| Setting | Purpose |
| --- | --- |
| `OPENCODE_BIN` | OpenCode executable, defaults to `opencode` |
| `OPENCODE_MODEL` | Model override. OpenCode uses its configured model when this is unset |
| `OPENCODE_TIMEOUT_SECS` | Timeout for an OpenCode invocation |
| `OPENCODE_MAX_STEPS` | Step limit for generation and repair |
| `OPENCODE_PERMISSION_MODE` | `readonly_mcp` (default), `readonly`, or `tool_free` |
| `OPENCODE_MCP_BIN` | Path to a specific `agentgen_tool` executable |
| `OPENCODE_ALLOW_MCP_VERIFY` | Make the driver verification tool available. Defaults to `true` |

The default permission mode allows read-only exploration of library source
and headers, plus calls to AgentGen MCP tools. Refiner associates retries
for a target with the same OpenCode session and can start a new session
if resuming fails. Driver verification uses scratch directories under
`output/<target>/misc/opencode_verify/`.

## Inspect a completed run

The CLI and MCP server use the same analysis. The commands below inspect
coverage and the evidence leading to a target in an existing LCMS run.

```sh
./target/release/agentgen_tool coverage-summary --target lcms
./target/release/agentgen_tool identify-bottlenecks --target lcms --limit 10
./target/release/agentgen_tool find-nearest-path --target lcms --query cmsDoTransform
```

`find-nearest-path` also accepts `--jump-id` and `--arm-id` for branch and
switch targets. Those selectors are available to the MCP tool as
`jump_id` and `arm_id`.

## Connect the MCP server directly

Add the local server to `opencode.json`. Replace the executable path
and target with those for your build.

```json
{
  "mcp": {
    "agentgen": {
      "type": "local",
      "command": [
        "/abs/path/to/target/release/agentgen_tool",
        "mcp",
        "--target",
        "lcms"
      ],
      "enabled": true
    }
  }
}
```

Add `--allow-verify` to make the driver verification tool available.
MCP verification defaults to `compile_only`, which checks source syntax,
types, and library linking. Full verification includes runtime checks
and can measure coverage. The CLI uses full verification by default.
Use `--mode compile-only` for a compilation check from the CLI.
