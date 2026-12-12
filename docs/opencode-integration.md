# AgentGen × OpenCode Integration

本文档说明重构后的 AgentGen 如何与 OpenCode 深度融合：在保留原有 `openai` / `dmx` 纯 LLM 后端（便于消融对比）的同时，新增 `PROVIDER=opencode` 混合代理后端，并将论文中的路径感知分析与分阶段验证能力封装为独立的 CLI 与 MCP 工具（`agentgen_tool`）。

## 1. 架构概览

| 论文动作（Table 1 / Algorithm 1） | 核心实现模块 | OpenCode 融合方式 |
| --- | --- | --- |
| `IdentifyBottleneckBranches` | `src/agentgen/analysis.rs` (`rank_bottleneck_candidates`) | MCP 工具 `agentgen_identify_bottleneck_branches` / CLI `agentgen_tool identify-bottlenecks` |
| `FindNearestPath` | `src/agentgen/analysis.rs` (`build_nearest_path_context`) | MCP 工具 `agentgen_find_nearest_path` / CLI `agentgen_tool find-nearest-path` |
| `PickBranch` | `src/agentgen/refiner_bridge.rs` (`evaluate_bottleneck_feasibility_with_opencode`) | `PROVIDER=opencode` 时自动由只读+MCP OpenCode Agent 评估瓶颈可达性 |
| `GenerateDriver` / `RefineDriver` | `src/agentgen/refiner_bridge.rs` (`generate_driver_for_bottleneck_with_opencode`) | `PROVIDER=opencode` 时自动挂载目标库只读源码权限与 AgentGen MCP 工具，迭代精炼驱动 |
| `VerifyDriverUsability` | `src/agentgen/verify.rs` (`verify_driver_source`) | MCP 工具 `agentgen_verify_driver_usability` / CLI `agentgen_tool verify-driver` |
| 辅助上下文查询 | `src/agentgen/analysis.rs` | MCP 工具 `agentgen_query_call_context`、`agentgen_query_api_gadgets`、`agentgen_get_coverage_summary` |

### 权限隔离原则

在驱动评估与精炼阶段，OpenCode 通过 `OPENCODE_CONFIG_CONTENT` 注入最小权限策略：
- 默认禁止任意修改或执行命令（`"*": "deny"`）
- 允许只读探索目标库源码与头文件（`"read": "allow"`, `"grep": "allow"`, `"glob": "allow"`, `"list": "allow"`）
- 允许调用 AgentGen MCP 工具（`"agentgen_*": "allow"`）
- 所有验证产物写入 `output/<target>/misc/opencode_verify/` 独立临时目录，不污染目标库

## 2. 构建

同时构建 `refiner` 与 `agentgen_tool`（`refiner` 在 `PROVIDER=opencode` 下会自动寻找同目录的 `agentgen_tool` 作为本地 MCP 服务器）：

```bash
cargo build --release --bin refiner --bin agentgen_tool
```

## 3. 模式一：混合编排模式（`PROVIDER=opencode` 运行 `refiner`）

```bash
export PROVIDER=opencode
export OPENCODE_BIN="opencode"                 # 可选，默认 "opencode"
export OPENCODE_MODEL="deepseek/deepseek-v4-flash" # 可选，不设则使用 OpenCode 默认模型
export OPENCODE_PERMISSION_MODE="readonly_mcp" # 可选：readonly_mcp（默认）| readonly | tool_free
export OPENCODE_MAX_STEPS=12                   # 可选，单次 Agent 最大步数（默认 12）
export OPENCODE_TIMEOUT_SECS=300               # 可选，单次调用超时（默认 300s）
export OPENCODE_ALLOW_MCP_VERIFY=true          # 可选，是否允许 Agent 在输出前调用 verify_driver_usability

./target/release/refiner lcms --refine-drivers-dir="./examples/lcms/fuzzer_1/fuzzers/" -c=16
```

切换回纯 LLM 基线进行消融实验只需修改 `PROVIDER`：
- `PROVIDER=openai`（需 `OPENAI_API_KEY`、`OPENAI_MODEL_NAME`）
- `PROVIDER=dmx`（需 `DMX_API_KEY`、`DMX_MODEL_NAME`）

## 4. 模式二：独立 CLI / OpenCode MCP 交互模式

### CLI 直接调用论文分析与验证能力

```bash
# 查看覆盖率与瓶颈汇总
./target/release/agentgen_tool coverage-summary --target lcms

# IdentifyBottleneckBranches
./target/release/agentgen_tool identify-bottlenecks --target lcms --max-remaining-jumps 3 --limit 10

# FindNearestPath
./target/release/agentgen_tool find-nearest-path --target lcms --query "cmsDoTransform"

# 查询调用上下文（callers / callees / 动态覆盖状态 / 源码）
./target/release/agentgen_tool query-call-context --target lcms --query "cmsDoTransform"

# 查询导出 API gadgets
./target/release/agentgen_tool query-api-gadgets --target lcms --only-uncovered --limit 30

# VerifyDriverUsability
./target/release/agentgen_tool verify-driver --target lcms --driver-file /path/to/candidate.cc --check-new-coverage
```

### 将 `agentgen_tool` 作为 MCP 服务器挂载到 OpenCode

可在 `OPENCODE_CONFIG_CONTENT` 或 `opencode.json` 中配置：

```json
{
  "mcp": {
    "agentgen": {
      "type": "local",
      "command": [
        "/abs/path/to/target/release/agentgen_tool",
        "mcp",
        "--target",
        "lcms",
        "--allow-verify"
      ],
      "enabled": true
    }
  }
}
```
