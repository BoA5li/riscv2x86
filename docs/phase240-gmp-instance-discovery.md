# GMP 6.3.0 构建实例发现

本步骤扫描一个真实 RV64 GMP 库构建中捕获的 C 编译上下文。分别记录源码站点、编译器检查 AST 中的出现实例和未检查的上下文。源码站点与实例用发行树相对路径、文件摘要和拼写字节区间匹配。同一宏在多个上下文的展开分别保留。没有匹配的站点仍可能在其他配置中激活，也可能缺少可绑定的位置信息。

## 运行

将 `TOOLING` 设为包含本次代码的工作树，将 `GMP_CAPTURE` 设为现有 GMP RV64 库构建捕获目录。该目录需要有同一构建的 `records.json` 和 `source.json`，以及保留的 `capture/`、原始源码和依赖。若需要重新捕获，请使用 [原工程构建流程](phase152-project-acquisition-stage-contracts.md) 中的 GMP 步骤。

```bash
python3 "${TOOLING:?}/experiment/discover_gmp_instances.py" \
  --records "${GMP_CAPTURE:?}/records.json" \
  --source-proof "$GMP_CAPTURE/source.json" \
  --clang "${RV2X86_SYSTEM_CLANG:-$(command -v clang)}" \
  --output "$GMP_CAPTURE/discovery-phase240"
```

输出目录需为新目录。`--batch-sources` 控制每批最多包含多少份源文件，默认 16，所有捕获的 C 编译上下文都进入计划。命令通过退出码 0 表示当前捕获范围的检查 AST 覆盖完成，3 表示已发布部分结果，2 表示输入或流程出错。

| 输出 | 内容 |
| --- | --- |
| `discovery.json` | 按源码站点和编译器实例分别记录关联结果、计数和覆盖状态 |
| `activation-plan.json`、`activation-ledger.json` | 捕获的编译上下文、批次、重放结果和失败详情 |
| `eligibility.json` | 实例的位置证据与尚未满足的翻译接入前提 |
| `batch-*/` | 独立的检查、复核和执行日志 |

汇总中的 `recordedInspectionAstCoverageComplete` 只针对这次捕获的库构建。上述记录可用于后续选择原生 GCC 实例绑定、构建闭包和 L0–L3 测试任务。所有这些后续结论都需要各自的证据。

复核实例资格清单可以执行：

```bash
python3 "${TOOLING:?}/experiment/preflight_project_macros.py" verify-eligibility \
  --input "${GMP_CAPTURE:?}/discovery-phase240/eligibility.json"
```
