# Phase238 片段功能覆盖与执行机制复验

Phase238 以 Phase237 的有限项目 L1、编译器及 C 接口 L2 和按声明选测的 L3 为基线。新增 L1 片段观测以独立结果保存，便于区分原项目输出比较和有双端片段命中证据的比较。

## 1. 代码与回归

在现有仓库根目录执行：

```bash
repo=$(git rev-parse --show-toplevel)
git -C "$repo" fetch origin refs/heads/phase238-fragment-and-mechanism-validation
tooling=$(mktemp -d "$repo/experiment/results/tooling-phase238-XXXXXX")
git -C "$repo" worktree add --detach "$tooling" FETCH_HEAD
export PYTHONPATH="$tooling/pytools"
py="${PHASE235_PYTHON:-$(command -v python3)}"
"$py" -m pytest -q -rs \
  "$tooling/pytools/tests/test_phase238_fragment_and_mechanism.py" \
  "$tooling/pytools/tests/test_phase237_scoped_l3.py" \
  "$tooling/pytools/tests/test_native_original_api.py" \
  "$tooling/pytools/tests/test_native_project_evaluation.py"
```

## 2. GMP 和 L1 片段观测

用 Phase225 的清单在 Phase238 工作树重新生成正式评估。发布证据包含框架版本身份，片段观测应使用本版本刚生成的正式结果。

```bash
experiment_root=$(mktemp -d "$repo/experiment/results/phase238-XXXXXX")
automate="$tooling/experiment/automate_native_project.py"
corpus_status=0
env PATH="${PHASE225_RECORDED_PATH:?}" PYTHONPATH="$tooling/pytools" \
  "$py" "$automate" project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "$experiment_root/corpus" \
  > "$experiment_root/corpus.log" 2>&1 || corpus_status=$?
printf 'corpus_status=%s result=%s\n' "$corpus_status" "$experiment_root"
```

`project-corpus` 用退出码 1 表示工作流已记账。生成 `corpus/progress.json` 后，执行：

```bash
fragment_status=0
env PATH="${PHASE225_RECORDED_PATH:?}" PYTHONPATH="$tooling/pytools" \
  "$py" "$automate" fragment-l1 \
  --corpus-progress "$experiment_root/corpus/progress.json" \
  --output "$experiment_root/fragments" \
  > "$experiment_root/fragment-l1.log" 2>&1 || fragment_status=$?
printf 'fragment_status=%s\n' "$fragment_status"
```

`corpus-fragments.json` 记录每个上下文的结果路径。单上下文入口接受 `--evaluation`，值为 `formal.resultPaths.evaluation`。其 `result.json` 可用 `check --input` 重新核验。

原 GMP 配置预期仍为 1 个上下文、1 个 finding、2 条已声明 L1 用例。若源码分支仍被排除，应看到 `source-excluded` 且状态为 `not-covered`，没有额外探针构建。寻找可达正例时，从上游允许的构建配置或项目入口选定用例，保留编译器判定和评估产物。已完成原 API 评估且只有一条类型化输入用例时，也可在单上下文入口追加 `--api-result`，复用其域合同并检查探针变体的链接归属。多个 API 输入可分别保留独立的单用例证据。

对符合观测条件的上下文，按编译器实例和已核对的编辑范围成批布置探针。每个配置重建一对独立变体。项目用例继续用原命令、输入和各端构建环境执行。去除探针记录后，每端输出及退出值须与自己的正式运行一致，且同一个用例中两端均观测到该语句的进入与完成，才能将它列入 `comparedHitCaseIndices`。缺少记录、插桩影响输出、工具缺失或编译范围不受支持会保留相应的未覆盖或证据不足结论。源端正常且两端命中的可比较用例存在差异时报告失败。片段观测退出码为 0（所有返回实例都有通过用例）、1（存在反例）或 3（仍有覆盖或证据缺口）。这些记录针对**插桩变体的语句边界**和对应功能比较。

## 3. 实际 L3 屏障机制正例

设置 `RV2X86_L3_FENCE_BACKEND` 为当前工作树对应的、已校准双 ISA 屏障后端清单，并设置 `RISCV2X86_TEST_FRONTEND` 为实际编译器前端。后端清单绑定实现文件，旧工作树生成的清单需要按现有后端构建流程重新校准。然后执行：

```bash
"$py" -m pytest -q -rs "$tooling/pytools/tests/test_l3_fence_production.py"
```

也可通过 `experiment/run_l3_fence_trace.py --scoped` 显式登记受支持的普通内存屏障种子。观测合同绑定片段、翻译计划、机制声明和实际执行区域。检查 L2 范围为 `compiler-and-c-interface`，L3 结果维度为 `execution_mechanism`，性质为 `sync.fence-mechanism`。真实执行轨迹和解码后的屏障机制可由审计入口回放。该后端目前覆盖受支持的普通相干内存全屏障映射，实验结论限于机制执行及合同匹配。
