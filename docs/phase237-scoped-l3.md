# Phase237 项目 L3 验证范围

默认项目评估按每个已翻译片段的已声明性质决定是否进入 L3。先构建和链接，再评估有限用例的功能执行结果，随后检查编译器与 C 接口。L3 在这些证据齐备时执行选中的实验。

| L3 性质 | 比较目标 | 结论范围 |
| --- | --- | --- |
| 缓存模型行为 | 将两端指定代码区域的观测转为逻辑对象内的读写事件，将序列输入同一个明确配置的缓存模型后比较结果 | 指定对象、样本、模型和初始状态 |
| 性能趋势 | 在各个平台上独立比较处理组与基准组，用重复测量和预先声明的统计标准检验同一方向或效果 | 指定平台环境、测量指标、样本与实验合同 |

普通访存结果、分支出口、原子操作的功能结果以及编译器屏障声明由原有层次或显式专项实验处理。缓存实验中的访存轨迹是模型输入，报告用 `evidenceOnlyProperties` 标明。只有结构观测的分支或屏障实验仍可作为专项诊断。真实硬件机制需要对应的测量性质、后端和证据。

在 `formal.intentRouting.fragmentDecisions` 可以看到每个片段的范围判定。被调度后还应查看 `originalEvaluation.attempts` 下的实际层结果及 `l3Result`。

| 判定 | 含义 |
| --- | --- |
| `not_applicable` | 明确声明无 L3 意图 |
| `outside_scope` | 已声明性质均在项目 L3 范围之外 |
| `inconclusive` | 未取得可信意图或必需观测，也可能是统计精度不足 |
| `needs_route` | 有声明要求，但当前缺少可用翻译候选 |
| `required` | 需要实际执行 L3，最终状态由验证器给出 |

缺后端的实验应保留 `inconclusive` 与具体原因。两端实验得出可判定的相反趋势或缓存模型结果矛盾时，应得到 `failed`。对同时声明缓存和性能的片段，当前两个后端各自覆盖一种性质，需要覆盖整组要求的实验后端才可给出统一通过结论。

## 复验

在隔离工作树中运行如下测试。它们覆盖范围筛选、Phase235 L2 接口证据绑定、缓存模型结果闭合、统计正反例、缺失后端、原项目回归。

```bash
export PYTHONPATH="$PWD/pytools"
python3 -m pytest -q -rs \
  pytools/tests/test_phase237_scoped_l3.py \
  pytools/tests/test_l3_memory_trace.py \
  pytools/tests/test_l3_statistical_experiment.py \
  pytools/tests/test_phase233_finite_l1.py \
  pytools/tests/test_phase235_compiler_interface_l2.py \
  pytools/tests/test_phase225_project_corpus.py
```

复用 Phase225 GMP 清单和此前记录的工具环境，使用新的输出目录。

```bash
PHASE237_RESULT=$(mktemp -d "$REPO/experiment/results/phase237-XXXXXX")
env PATH="${PHASE225_RECORDED_PATH:?}" PYTHONPATH="$PWD/pytools" \
  "${PHASE235_PYTHON:?}" experiment/automate_native_project.py project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "$PHASE237_RESULT/corpus" \
  --profile-output "$PHASE237_RESULT/corpus-profile.json" \
  > "$PHASE237_RESULT/corpus.log" 2>&1
```

在 `corpus/progress.json` 里核对 `workflowAccounted`、上下文数和 finding 数，再核对 L0 至 L2 的结果、L1 用例数和 `formal.intentRouting`。该命令约定用退出码 1 表示工作流已经记账。若用的是 Phase235 同一 GMP 种子及配置，预期仍为一个上下文、一个 finding、两条有限 L1 用例，以及 L0、L1、L2 均通过。缺少 L3 意图时显示 `intent-missing`，且该尝试没有 L3 执行层记录。

缓存模型的双 ISA 轨迹复验前提是可用的 QEMU/TCG 后端、真实前端和相应构建工具。可用已部署的后端清单运行仓库的真实轨迹回归。这个回归覆盖既有采集链，项目范围策略和接口证据适配由上面的 Phase237 测试覆盖。若需确认项目流程中的完整正例，使用带有可信 L3 声明的种子及与当前产物、环境绑定的注册后端，再核对实际 L3 报告。

```bash
export RISCV2X86_TEST_FRONTEND=/absolute/path/to/riscv2x86
export RV2X86_L3_TRACE_BACKEND=/absolute/path/to/trace-backend.json
python3 -m pytest -q -rs pytools/tests/test_l3_memory_trace_production.py
```
