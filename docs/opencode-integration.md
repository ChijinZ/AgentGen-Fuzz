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

将已有 LCMS driver 放到 `drivers_to_be_refined/lcms/`，或用 `--refine-drivers-dir` 指向其目录。

```bash
export PROVIDER=opencode
export OPENCODE_BIN="opencode"                 # 可选，默认 "opencode"
export OPENCODE_MODEL="deepseek/deepseek-v4-flash" # 可选，不设则使用 OpenCode 默认模型
export OPENCODE_PERMISSION_MODE="readonly_mcp" # 可选：readonly_mcp（默认）| readonly | tool_free
export OPENCODE_MAX_STEPS=12                   # 可选，单次 Agent 最大步数（默认 16）
export OPENCODE_TIMEOUT_SECS=300               # 可选，单次调用超时（默认 300s）
export OPENCODE_ALLOW_MCP_VERIFY=true          # 可选，是否允许 Agent 在输出前调用 verify_driver_usability

./target/release/refiner lcms --refine-drivers-dir="./drivers_to_be_refined/lcms/" -c=16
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

## Optimization Pass 1

函数间候选通过筛选后不足阈值时，refiner 会补充已覆盖函数中的单次翻转 frontier：
仅部分方向/分支执行过的布尔分支与 `switch` arm。合并所有 driver/API 的方向观测后再判断，排除系统头文件、
`FDSan.h` 与 fuzzer 入口。排序继续使用入口距离、剩余跳转数、预估新增行数（及分支独占下游收益）。
同一函数可以有多个分支目标，旧瓶颈与 checkpoint 文件仍可加载。

`identify-bottlenecks` 和 `find-nearest-path` 的 JSON 包含 `target_kind`、原始条件行、
所需方向及 ±10 行带行号源码。指定某一分支可使用：

```bash
./target/release/agentgen_tool find-nearest-path --target cJSON --func-index 42 --jump-id 123
```

MCP 的 `find_nearest_path` 同样接受可选 `jump_id`。`refiner_summary.json` 的
`bottlenecks.covered_count` 对函数内目标检查生成 driver 是否命中所需方向，
`targets` 给出逐目标结果，`unique_covered_targets_count` 按函数/分支/方向去重；
原有 `unique_covered_count` 继续统计唯一函数数。

API 选择每轮并发不超过剩余所需 API 数；`AGENTGEN_API_SELECT_PAR_N` 可指定上限，
OpenCode 默认 6，其他 provider 默认 30。OpenCode API 生成使用 `agentgen-api-driver`，
在目标源码目录按现有 `OPENCODE_PERMISSION_MODE` / MCP 配置检查声明、结构体与用法。
PickBranch 最多 8 步，并要求最多 4–6 次工具调用、预留最终 JSON；生成/修复继续使用
`OPENCODE_MAX_STEPS`（默认 16）。同一目标的生成与重试保存 session ID，通过
`--session` 续接，续接失败自动尝试新会话。`openai` / `dmx` 保留原有 chat 生成路径。

## Optimization Pass 2

- `AGENTGEN_REFINE_ROUNDS`：frontier 扩展轮数，默认 `1`，限制为 `1..=10`。每轮使用上一轮已接受 driver 更新后的动态信息，跳过已尝试及已覆盖目标；发现数或新增覆盖 driver 数为零时提前结束。
- `AGENTGEN_MAX_INTRA_PER_FUNC`：每轮 top-K 中单个函数的 intra-procedural 候选上限，默认 `2`，最小 `1`。完整 frontier 保留，后续轮次仍可选择尚未尝试的分支。
- `refiner_summary.json` 新增 `rounds` 数组，包含轮次、发现/接受数及轮后分支/行/函数覆盖数；测量缺失时为 `null`。旧顶层键和 checkpoint 阶段名称保留，轮内状态随 progress 一同保存恢复。
- MCP `verify_driver_usability` 默认 `mode: "compile_only"`，只检查转义、语法/类型及与目标库的编译链接，不运行候选，也不采集覆盖率（即使传入 `check_new_coverage: true`）。成功时 `stage_reached` 为 `compile_only`，`compilable: true`，运行相关的 `executable`/`usable` 仍为 `false`，`error_kind: null`。耗时取决于编译规模，通常约 1–2 秒。
- CLI 保持完整验证默认值：`agentgen_tool verify-driver --target lcms --driver-file candidate.cc`；快速预检使用 `--mode compile-only`。MCP 完整验证使用 `"mode": "full"`。

OpenCode 的 driver-refiner 和 api-driver 在工具可用时，可在最终 JSON 前调用一次：

```json
{"driver_code": "<complete candidate source>", "mode": "compile_only"}
```
