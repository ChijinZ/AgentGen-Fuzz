## Refiner：基于 LLM 的模糊测试驱动精炼工具

Refiner 是一个命令行工具，面向某个 C/C++ 库及其已有 fuzz drivers，自动生成、编译并运行新的 drivers，以突破未覆盖函数上的覆盖率瓶颈。

### 使用

#### 构建

```
cargo build --release
```

生成的可执行文件位于 `./target/release/refiner`。

#### 先决条件与环境

先执行以下命令（Docker 环境中的真实路径）：

```
export OPENAI_API_KEY="<your_openai_api_key>"
export OPENAI_MODEL_NAME="gpt-5-mini"
export RUST_BACKTRACE=1
export PATH="/root/llvm-17/release/INSTALL/bin:$PATH"
export INSTRUMENTATION_RUNTIME_LIB_PATH="/root/llm_solver/target/release/libinstrument_runtime.so"
```

变量说明：

- OPENAI_API_KEY / OPENAI_MODEL_NAME：用于 LLM 请求的鉴权与模型选择。
- https_proxy / http_proxy：在 Docker 中访问 OpenAI 的可选代理。
- RUST_BACKTRACE：出错时开启 Rust 回溯信息便于排查。
- PATH：确保使用带自定义插桩的 LLVM 工具链（clang/clang++）。Docker 中为 `/root/llvm-17/release/INSTALL/bin`。
- INSTRUMENTATION_RUNTIME_LIB_PATH：插桩运行时 .so 的绝对路径，工具会以链接器参数注入。Docker 中为 `/root/llm_solver/target/release/libinstrument_runtime.so`。

#### 准备目标（以 lcms 为例）

```
cd data/lcms
bash build.sh
```

完成后生成产物在 `output/build` 下。Docker 镜像中已预编译，可跳过此步。

#### 运行

保留现有输出目录即可断点续跑。要从头开始，请先将旧输出目录移到其他位置。

运行命令：

```
./target/release/refiner lcms --refine-drivers-dir="./drivers_to_be_refined/lcms/" -c=122
```

- `lcms`：目标工程名（需与 `data/` 下条目一致）。
- `--refine-drivers-dir`：已有 drivers 的目录（每个 driver 内包含 `LLVMFuzzerTestOneInput`）。
- `-c, --cores`：并发使用的 CPU 核数（如 `-c=122`，按机器资源调整）。

一次完整运行通常约 6 小时。生成的所有东西在`output/lcms/`下。生成的待精炼 drivers 路径：`misc/new_drivers_vec.json`；精炼前后覆盖率汇总：`misc/refiner_summary.json`。

### 技术细节

#### 内部流程（概览）

1) 环境与配置
   - 初始化 OpenAI 环境变量，解析 CLI（`target`、`--refine-drivers-dir`、`-c/--cores` 等），设置日志与 Rayon 线程池。
   - 启动阶段执行一次 OpenAI 连接性快速校验。

2) 输入 driver 收集与动态信息采集
   - 从 `--refine-drivers-dir` 读取全部 drivers。
     - 能直接解析为内部格式的，直接加载；
     - 否则用 LLM 推断其使用的 API gadgets，并对 driver 进行补全包装。
   - 编译/执行每个 driver 做正确性校验与基线覆盖收集，保存可用 drivers 并入队。
   - 在“正常” fuzz 窗口下运行可用 drivers，结合自定义插桩采集动态信息（覆盖分支、覆盖函数等，详见 `src/dynamic_analysis_helper.rs` 中 `StaticInfoFromInstrumentation` 与 `DynamicInfoFromInstrumentation`）。
   - 持久化状态快照（monitor、deopt、observer）。

3) 瓶颈函数发现
   - 依据分支距离与实用阈值筛选“接近可达但未覆盖”的函数，并以最小堆优先队列排序；算法实现在 `find_bottleneck_functions`。
   - 序列化至 `misc/bottleneck_functions.json`。

4) Driver 精炼迭代
   - 按优先队列逐个处理瓶颈函数，迭代向 LLM 请求能覆盖该函数的新 driver。提供上下文包括：
     - 最相关的现有 driver；
     - 目标路径的调用点源码；
     - 该路径上未覆盖的分支条件；
     - 几乎到达目标函数的关键 API；
     - 之前迭代的错误反馈和“thoughts”。
   - 生成的 driver 编译并进行短时间 fuzz：若带来新增覆盖，则接受并跳出该瓶颈；否则继续带反馈迭代（受 `MAX_REFINE_ITERATION` 限制）。
   - 所有提示与回复记录到 `misc/llm_record.txt`。

5) 运行精炼 drivers 并更新覆盖
   - 对新接受的 drivers 在“新 driver” fuzz 窗口内运行以巩固覆盖；更新 observer 与队列。
   - 重新评估瓶颈以便报告。

6) 汇总
   - 写入 `misc/refiner_summary.json`（各阶段计时、精炼前后覆盖、瓶颈覆盖数据）与 `misc/observer_final.json`。

#### 运行时配置

下列环境变量在启动时读取。时间单位为秒。使用 `-c` 设置 Rayon 线程数。
`--query-budget` 仅适用于 fuzzer 入口，Refiner 没有按费用停止的机制。

| 环境变量 | 默认值 |
| --- | ---: |
| AGENTGEN_NORMAL_FUZZ_TIMEOUT_SECS | 7200 |
| AGENTGEN_NEW_DRIVER_FUZZ_TIMEOUT_SECS | 21600 |
| AGENTGEN_MAX_REFINE_ITERATION | 10 |
| AGENTGEN_USEFUL_BOTTLENECK_THRESHOLD | 40 |
| AGENTGEN_MAX_NEW_DRIVER_FOR_UNCOVERED_APIS | 30 |

### 检查点与恢复

同一输出目录同时只能有一个写入进程。每个阶段结束后，Refiner 原子发布
`misc/refiner_checkpoint.json`。版本 2 记录输入指纹、配置、阶段、下一个程序编号和文件校验值。
`misc/checkpoints/` 保存不可变快照，源文件和覆盖率文件按内容去重。请保留整个检查点目录。

- 使用相同的输入、目标、配置和模型重启。程序会校验已提交的文件，修复工作副本并跳过已完成的阶段。中断时留下的程序编号不会重用。
- 最终阶段已经提交时，重启会直接恢复原有汇总，不连接模型服务。已提交的阶段耗时、覆盖率和检查历史保存在快照中。
- 旧版快照仍可通过分析接口读取。版本 1 检查点和没有清单的历史运行缺少阶段信息，无法直接续跑。请保留原目录，在新的输出目录中开始新运行。
- `refiner_tasks.json` 记录每次派发。任务从 `Pending` 转为 `Produced`、`NoResult`、`Failed` 或 `Cancelled`。恢复时，未收到结果的任务标为 `Cancelled`，重试单独计数。
- `refiner_summary.json` 中的 `partial` 表示存在失败或取消的任务，或有指标缺失。缺失值为 `null`，实测零值为 `0`。运行出错时会尽可能写入 `failed` 和错误原因。
- `observer_final.json` 使用 JSON。读取时兼容旧版 YAML 快照。检查历史保留所有事件，汇总按程序的最后一次检查计数。

离线回归测试使用临时目录和模拟数据，无需模型服务。

~~~sh
cargo test --locked --offline --test refiner
~~~
