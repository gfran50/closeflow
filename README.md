# CloseFlow — Python I/O 句柄泄漏静态分析

CloseFlow 检查 Python 函数退出时是否可能遗留尚未关闭的文件、归档或 SQLite 连接。工具分析 Python 源码，输出获取位置、退出位置及相关控制路径，适用于 I/O 脚本、命令行工具和代码审查。

[项目报告](REPORT.md) · [示例](examples/demo.py) · [评估脚本](evaluation/) · [测试](tests/)

## 快速运行

需要 Python 3.12 或更高版本。进入仓库根目录即可运行，运行时只用 Python 标准库。

```sh
python -m closeflow examples/demo.py
python -m closeflow --show-coverage path/to/project
python -m closeflow --format json --check path/to/project
python -m closeflow --strict-coverage --annotated-guards-only path/to/project
```

可通过 `python -m pip install .` 安装 `closeflow` 命令。

`examples/demo.py` 会产生两条 `CF001` 诊断。一条来自 `json.load` 先抛异常，文件随后没有清理机会。另一条来自条件分支提前返回。两者分别需要用 `with` 覆盖整个使用区间，或把提前返回移到打开文件之前。

```text
examples/demo.py:8:14: CF001 read_settings may leave a handle open on raise (exit line 9)
  L8: acquire handle at column 14
  L9: opaque call may raise
  L9: read_settings exits with this handle open
```

## 输入和输出

- 输入接受一个或多个 `.py` 文件或目录，目录递归扫描，常见虚拟环境和构建目录自动跳过。
- `CF001` 记录潜在的所有权泄漏。同一获取位置可能按退出类型分别报告。列号为从 1 开始的 UTF-8 字节偏移，与 Python AST 的定位方式一致。
- `CF000` 记录分析假设与覆盖边界，例如推断形参具有稳定真值、文件交给不透明调用或调用摘要达到预算。使用 `--show-coverage` 查看这些位置。JSON 始终包含覆盖说明、获取点、统计值和输入错误。
- 默认返回码为 0。加 `--check` 后，发现泄漏诊断返回 1。输入错误、文件分析达到预算，或开启 `--strict-coverage` 后出现覆盖说明时返回 2。每文件默认允许 20,000 步，每个调用摘要默认最多 2,000 步，可分别用 `--state-limit`、`--summary-limit` 调整。

| 获取接口 | 释放规则 |
| --- | --- |
| `open`、`io.open`、可解析的 `Path.open`、`os.fdopen`、`io.FileIO`、`codecs.open`、`tokenize.open` | `close()` 或文件上下文 |
| `gzip.open`、`bz2.open`、`lzma.open`、`tarfile.open` | `close()` 或压缩流／归档上下文 |
| 可确定接收者类型的 `socket.socket.makefile` | `close()` 或文件上下文，跟踪的是返回流 |
| `sqlite3.connect` | `close()` 或 `contextlib.closing`。连接本身的 `with` 管理事务 |

分析处理标量别名、同模块直接调用和文本编解码失败。保存 `read = h.read` 后再调用 `read()`，关闭义务仍属于原文件。对标准 `@contextmanager` 的独立 `yield` 语句，分析同时检查使用者正常退出和抛出异常时的清理路径。

已识别的预留接口（如 `os.open`）、接收者无法解析的 `.open()` 或 `.makefile()` 调用、定义函数时执行的直接文件获取会产生 `CF000`。动态分派、对象字段的全生命周期和跨模块包装器属于模型边界。`--annotated-guards-only` 仅对有 `bool` 注解的入口参数建立真值关联。

## 复现

```sh
python -m unittest discover -s tests -v
python -m evaluation.benchmark --timings
python -m evaluation.cpython_audit ./build/cpython-v3.12.12 --fetch
python -m evaluation.package_corpus ./build/pypi --fetch --timings
```

单元测试和合成程序实验可离线运行。CPython 审查和 PyPI 扫描使用经过 SHA-256 校验的输入。八个软件包的独立语法清点得到 27 处直接获取，分析器识别 26 处。Click 的 3 个告警位置对应 4 条退出路径，均通过故障注入重放。逐点记录、覆盖边界及五次计时见[软件包实验](REPORT.md#44-pypi-软件包扫描)。外部规则对照需单独安装指定的 Ruff。

```sh
python -m pip install ruff==0.12.0
python -m evaluation.ruff_comparison
```

[完整实验结果](evaluation/results/)
