# CloseFlow — Python 文件句柄泄漏静态分析

CloseFlow 检查 Python 函数在返回、自然结束或异常退出时，是否可能遗留由该函数持有、尚未关闭的文件句柄。它解析源代码，输出获取位置、退出位置与一条解释诊断的抽象路径。工具适合用于 I/O 脚本、命令行工具和提交前审查。

[项目报告](REPORT.md) · [示例](examples/demo.py) · [评估脚本](evaluation/) · [测试](tests/)

## 快速运行

需要 Python 3.12 或更高版本。进入仓库根目录即可运行，运行时只用 Python 标准库。

```sh
python -m closeflow examples/demo.py
python -m closeflow --show-coverage path/to/project
python -m closeflow --format json --check path/to/project
```

可通过 `python -m pip install .` 安装 `closeflow` 命令。

`examples/demo.py` 会产生两条 `CF001` 诊断。一条来自 `json.load` 先抛异常，文件随后没有清理机会。另一条来自条件分支提前返回。两者分别需要用 `with` 覆盖整个使用区间，或把提前返回移到打开文件之前。

```text
examples/demo.py:8:14: CF001 read_settings may leave a file open on raise (exit line 9)
  L8: acquire handle at column 14
  L9: opaque call may raise
  L9: read_settings exits with this handle open
```

## 输入和输出

- 输入接受一个或多个 `.py` 文件或目录，目录递归扫描，常见虚拟环境和构建目录自动跳过。
- `CF001` 记录潜在的所有权泄漏。同一获取位置可能按退出类型分别报告。列号为从 1 开始的 UTF-8 字节偏移，与 Python AST 的定位方式一致。
- `CF000` 记录会影响分析覆盖的事件，例如句柄存入对象字段、交给不透明调用、遇到不受支持的语句或耗尽状态预算。使用 `--show-coverage` 查看这些位置。JSON 始终包含覆盖说明、获取点、统计值和输入错误。
- 默认返回码为 0。加 `--check` 后，发现诊断返回 1。输入错误、状态预算耗尽，或开启 `--strict-coverage` 后出现覆盖说明时返回 2。预算默认每文件 20,000 个求值与工作表步骤，可用 `--state-limit` 调整。

分析围绕函数内的文件所有权，支持 `open`、`io.open`、部分 `Path.open`、可解析的导入别名、标量别名、常用控制语句与同模块直接调用。对象字段和容器的全生命周期、动态分派、递归、异步与生成器属于当前模型边界。无告警的文件仍需结合覆盖说明及项目报告的适用条件判断。

## 复现

```sh
python -m unittest discover -s tests -v
python -m evaluation.benchmark --timings
python -m evaluation.cpython_audit ./build/cpython-v3.12.12 --fetch
```

前两项可以离线运行。第三项按 SHA-256 校验十个 CPython 文件，并复现两个 `gzip` 异常清理场景。其输入只使用经校验的标准库源码与内存测试流。
