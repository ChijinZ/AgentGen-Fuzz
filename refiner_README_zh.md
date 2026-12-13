# Refiner 使用说明

Refiner 接收一个 C 或 C++ 库以及已有的模糊测试驱动。驱动是把测试输入交给库处理的小程序。
Refiner 会建议怎样修改这些驱动，以测试库中更多的代码。编译方法见[仓库说明](README.md#build-on-linux)。

## 运行前需要准备

- 一套能记录函数和分支执行情况的定制 LLVM 17，以及配套的 Linux 动态库。这两项需要另行准备。
  将 LLVM 安装目录下的 `bin` 放在 `PATH` 首位，并将
  `INSTRUMENTATION_RUNTIME_LIB_PATH` 设为动态库的绝对路径。
- 已编译的目标库和你自己的输入驱动。`data/` 下的脚本从 `MY_LLVM_BIN` 查找 LLVM。
  执行这些脚本可能下载依赖或替换目标库已有的构建目录。
- OpenAI 或 DMX 账号。使用 OpenAI 时，设定 `PROVIDER=openai`，并提供
  `OPENAI_MODEL_NAME` 和 `OPENAI_API_KEY`。使用 DMX 时，设定 `PROVIDER=dmx`，
  并提供 `DMX_MODEL_NAME` 和 `DMX_API_KEY`。

## 查看命令行选项

编译后，在仓库根目录运行以下命令。这里的模型名只是为了显示帮助，命令不会连接模型服务。

```sh
PROVIDER=openai OPENAI_MODEL_NAME=help-only ./target/release/refiner --help
```

库名对应 `data/` 下的项目名称。`--refine-drivers-dir` 指定你已有的驱动目录。
程序会在编译时使用的源码目录下查找库配置和输出目录，运行时需要保留这个目录。
