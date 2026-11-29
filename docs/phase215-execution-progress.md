# Phase215：原执行链衔接、条件求值与意图路由

基于 Phase214 `cc282b424ccf505dfaebe9ed27130e06f3181205`。

## 已实现

- 源条件按 C 短路规则求值，不再要求未求值右操作数的查询合同。求值路径上的未知调用、运行时值、非法转换仍保留未知；复用原类型化整数规则处理无符号乘法和移位、声明绑定的分支提示值合同。不改写待测程序。
- `api-tasks` 从已检查的多配置/多入口 inventory 生成可直接交给原 `api-corpus --evaluate` 的任务。每项使用它自己的配置、函数 AST 路径、域和假设来源；不复制另一函数的域、不按名称匹配。排除项仍执行正式评估；未配置入口的 finding 仍在 selection.json 中列出。
- 工程请求依据原报告中的种子意图决定是否请求原 L3。已声明但不完整的意图不能静默降为 L0–L2。缺失意图明确记为 intent-missing，不推断 NONE。显式 L3 后端通过 `api-assess --l3-registry` 接入原 capability resolver，必须匹配当前工程 environmentId，且保留后端自身检查。
- 原评估器从已审计工程报告派生 L3 需求；普通 staged 报告继续原检查。没有新增翻译或 L3 比较实现。
- 两个 L2 维度共享同一编译器 RTL/精确实例擦除产物，原检查器每次重新检查主体、命令、编译器及对象。观测执行与证据目录仍分开，不共享批准或有效性缓存。

## 当前不能宣称完成的能力

本轮没有实现完整机器 ABI、任意内部访问合法性、所有外部依赖的语义摘要、自然运行映像、规范机器指令执行覆盖或独立程序语义审计。
这需要实际证明生产者和与当前产物绑定的证据。源排除与对象字节不变不能替代运行时 L2 或上述证明。
当前 GMP 排除实例预计仍为 inconclusive；同配置重跑不会将其变成可执行实例。
一份有效任务清单不证明整个上游语料已覆盖。需要继续注册真实配置及其各自的合法入口合同。

## 1. 获取代码并创建新输出

在原 .venv-l2 的同一 Bash 终端逐块执行，不复制终端提示符。

```bash
set +e
git -C "$REPO" fetch origin phase215-checked-execution-progress
```

```bash
export PHASE215_TOOLING="$(mktemp -d "$PREP_ROOT/tooling-phase215-XXXXXX")"
rmdir "$PHASE215_TOOLING"
git -C "$REPO" worktree add --detach "$PHASE215_TOOLING" origin/phase215-checked-execution-progress
git -C "$PHASE215_TOOLING" rev-parse HEAD
export PHASE215_PARENT="$(mktemp -d "$PHASE214_PARENT/phase215-XXXXXX")"
export PYTHONPATH="$PHASE215_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE215_CLI="$PHASE215_TOOLING/experiment/automate_native_project.py"
printf 'PHASE215_PARENT=%s\n' "$PHASE215_PARENT"
```

## 2. 回归

```bash
python3 - <<'PY' > "$PHASE215_PARENT/regression.log" 2>&1
import os
import re
import subprocess
import sys
from pathlib import Path
root = Path(os.environ['PHASE215_TOOLING'])
workflow = root / '.github/workflows/phase215-execution-progress.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 40 or len(set(paths)) != 40 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
PHASE215_STATUS=$?
printf 'regression_status=%s\n' "$PHASE215_STATUS"
tail -n 30 "$PHASE215_PARENT/regression.log"
```

必须为 0。这里包含真实宿主 GCC 执行及篡改反例，但不等于真实 RV64/GMP 的完整证明。

## 3. 原翻译与正式评估

```bash
python3 "$PHASE215_CLI" api-replay --previous-result "$PHASE208_PARENT/api-campaign/result.json" --output "$PHASE215_PARENT/task" --stop-after preflight --profile-output "$PHASE215_PARENT/preflight-profile.json" > "$PHASE215_PARENT/preflight.log" 2>&1
PHASE215_STATUS=$?
printf 'preflight_status=%s\n' "$PHASE215_STATUS"
test -s "$PHASE215_PARENT/task/preflight.json"
```

预检的正常诊断状态为 1，文件必须存在。若没有该文件，停止并检查日志。

```bash
python3 "$PHASE215_CLI" api-assess --preflight "$PHASE215_PARENT/task/preflight.json" --complete-api --output "$PHASE215_PARENT/assessment" --profile-output "$PHASE215_PARENT/assessment-profile.json" > "$PHASE215_PARENT/assessment.log" 2>&1
PHASE215_STATUS=$?
printf 'assessment_status=%s\n' "$PHASE215_STATUS"
```

0 表示该请求的原评估结果 verified，1 为已完成但未验证，2 为异常。不能预设当前排除实例为 0。
检查 assessment/contracts/intent-routing.json、l3-requirements.json、validation-plan.json 和 assessment/result.json。
当前种子没有意图时应明确 intent-missing；有意图时应请求 L3，前层未通过时仍严格记为未执行。
若已有当前种子的真实 L3 后端 descriptor，在新 assessment 输出目录执行上条命令并追加 `--l3-registry /absolute/path/descriptor.json`。
不要手改 environmentId 来复用另一工程的后端合同；应由对应后端生成器绑定当前产物和环境。

## 4. 从已登记配置生成并运行批量任务

```bash
python3 "$PHASE215_CLI" api-inventory --preflight "$PHASE215_PARENT/task/preflight.json" --output "$PHASE215_PARENT/instance-inventory.json" > "$PHASE215_PARENT/inventory.log" 2>&1
```

若已有其他本轮真实配置/入口预检，给同一条命令追加相应的 `--preflight /absolute/path/preflight.json`，并使用新输出文件。
不要通过修改原源码条件创建“可达”配置。

```bash
python3 "$PHASE215_CLI" api-tasks --inventory "$PHASE215_PARENT/instance-inventory.json" --output "$PHASE215_PARENT/task-selection" > "$PHASE215_PARENT/task-selection.log" 2>&1
PHASE215_STATUS=$?
printf 'task_selection_status=%s\n' "$PHASE215_STATUS"
```

必须为 0。selection.json 的 unconfiguredFindingCount 必须单独报告，不能从实验分母中丢弃。

```bash
python3 "$PHASE215_CLI" api-corpus --manifest "$PHASE215_PARENT/task-selection/tasks.json" --output "$PHASE215_PARENT/api-corpus" --evaluate --max-tasks 1 --profile-output "$PHASE215_PARENT/corpus-profile.json" > "$PHASE215_PARENT/corpus.log" 2>&1
PHASE215_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE215_STATUS"
```

当前 CLI 批量结果使用 1 表示全部已记账、3 表示预算用尽尚有任务；二者均不是全部语义验证通过。
多任务时在同一 output 上追加 --resume，profile 和日志使用新的文件名。不要盲目重试 blocked 任务。
本命令可能重新执行原准备、翻译和评估，所以先完成单任务检查再扩展注册配置。
自有批量清单的每个任务可以声明可选字段 l3Registry（该种子原 L3 descriptor 的绝对路径），
必须配合 --evaluate；原批量计划固定该文件身份，并逐任务传递给原 assessment。
自动生成的 selection/tasks 不会猜测或跨配置复制 L3 后端；修改生成的 tasks 后，不能继续声称它通过原 selection 检查。

## 5. 独立只读检查

```bash
python3 "$PHASE215_CLI" check --input "$PHASE215_PARENT/assessment/result.json" --profile-output "$PHASE215_PARENT/check-cached-profile.json" > "$PHASE215_PARENT/check-cached.log" 2>&1
PHASE215_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE215_STATUS"
```

```bash
python3 "$PHASE215_CLI" check --input "$PHASE215_PARENT/assessment/result.json" --verification-cache-mib 0 --profile-output "$PHASE215_PARENT/check-no-cache-profile.json" > "$PHASE215_PARENT/check-no-cache.log" 2>&1
PHASE215_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE215_STATUS"
cmp "$PHASE215_PARENT/check-cached.log" "$PHASE215_PARENT/check-no-cache.log"
PHASE215_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE215_STATUS"
```

```bash
python3 "$PHASE215_CLI" check --input "$PHASE215_PARENT/task-selection/selection.json" > "$PHASE215_PARENT/selection-check.log" 2>&1
python3 "$PHASE215_CLI" check --input "$PHASE215_PARENT/api-corpus/progress.json" > "$PHASE215_PARENT/corpus-check.log" 2>&1
```

检查状态应为 0。记录检查不会重新执行编译/程序，也不等于程序语义证明。

## 反馈与剩余分析依据

反馈 regression.log、assessment/result.json、assessment/contracts/intent-routing.json、
assessment/contracts/l3-requirements.json、task-selection/selection.json、api-corpus/progress.json 和 profiles。

剩余完整证明不应继续依赖同一排除实例的重复日志。需要：

1. 真实可达编译配置及该入口自身的合法输入合同；通过本轮 inventory/task-selection 显示哪些尚未注册。
2. 原调用图列出的外部目标的实际定义产物、链接归属及代码/对象合同，用于实现并核验依赖效果摘要。
3. ABI、内部访问和自然映像证明所需的实际机器/访问事件，与本轮源码、对象和加载映像身份绑定。
4. 每个种子的原意图合同及适用后端；缺失时明确报告，不从 GMP 名称或输出一致性推断常数时间。

这些仍需要实现和验证相应生产者，本轮没有把它们标成已完成。
