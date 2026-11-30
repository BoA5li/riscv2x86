# Phase217：机器控制流与 SP 前提的实际派生

基线：Phase216 `7b6a515ecbd5c1945c5dda7ad27ddba0882fb52e`。

本轮不是完整 GMP L0–L3 验收。它将原来仅线性盘点的机器分析推进到结构化正常控制流和 SP 仿射数据流，并接入原工程收据的独立重派生。完整调用 ABI、保存寄存器、返回地址身份、内部访问、依赖效果、三上下文精化和 L3 属性仍需后续实现。不会删除这些义务或把有限观察改为通过。

## 改动

- 复用原 `program_machine_inventory` 的 SLEIGH 解码，不实现其它翻译路径。
- 按结构化 P-code 保留条件边、局部相对跳转、机器分支、返回和可能的调用续接；不会按文本或函数名识别语义。
- 基于有限高度数据流格推导 SP 偏移；循环发生不一致时扩大为未知。处理临时量生命周期、重叠寄存器写入及未知加载。调用无已核验合同则丢弃状态保证。
- 区分正常返回后的 SP 关系和返回地址身份。AMD64 普通 `ret` 弹出返回地址后的关系为入口 SP+8，RV64 为入口 SP；这不证明返回地址正确或访问合法。
- 原 `program_checked_evidence` 在重新核验机器清单后输出紧凑前提摘要；原完整证明义务不因此消失。
- 新增只读入口分析既有的源、目标库，无须重复运行编译器、测试程序或整个工程评估。历史收据只作字节选择器，不作为新验证器的当前验证证据。
- 修正旧 L0 CI 用 smoke 参数调用严格完整矩阵的问题，运行完整 GCC/Clang × O0/O2/O3 × none/ASan/UBSan 矩阵，未放宽验证器。

## 已有材料核验

上传的工程配置、请求、两份构建收据、两份预处理输入均已在本地全量解码并与原清单核对摘要、长度。两份输入的唯一差异是当前源条件排除分支内的汇编替换。

本地 GCC 对两份输入的重建产生相同的所选函数代码，机器分析仍保留依赖调用和区域外跳转义务。这是新编译器下的诊断重建，不是用户记录中 GCC 7 对象、库、程序的替代证明。消息中的两个对象已由用户本地校验；本轮没有将消息中的完整对象再次重建为本地文件。

## 1. 获取独立工作树

在原 .venv-l2 的 Bash 终端逐块执行。先确认已有变量有效：

```bash
printf 'REPO=%s\nPREP_ROOT=%s\nPHASE216_PARENT=%s\n' "$REPO" "$PREP_ROOT" "$PHASE216_PARENT"
git -C "$REPO" fetch origin phase217-proof-boundaries
```

```bash
export PHASE217_TOOLING="$(mktemp -d "$PREP_ROOT/tooling-phase217-XXXXXX")"
rmdir "$PHASE217_TOOLING"
git -C "$REPO" worktree add --detach "$PHASE217_TOOLING" origin/phase217-proof-boundaries
git -C "$PHASE217_TOOLING" rev-parse HEAD
export PHASE217_PARENT="$(mktemp -d "$PHASE216_PARENT/phase217-XXXXXX")"
export PYTHONPATH="$PHASE217_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE217_MACHINE_CLI="$PHASE217_TOOLING/experiment/analyze_program_machine.py"
printf 'PHASE217_PARENT=%s\n' "$PHASE217_PARENT"
```

## 2. 原流程与新增反例回归

```bash
python3 - <<'PY' > "$PHASE217_PARENT/regression.log" 2>&1
import os
from pathlib import Path
import re
import subprocess
import sys
root = Path(os.environ['PHASE217_TOOLING'])
workflow = root / '.github/workflows/phase217-machine-prerequisites.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 45 or len(set(paths)) != 45 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
PHASE217_STATUS=$?
printf 'regression_status=%s\n' "$PHASE217_STATUS"
tail -n 30 "$PHASE217_PARENT/regression.log"
```

退出应为 0。反例包括栈未恢复、分支合流不一致、ESP 局部写入、未知 SP 加载、P-code 内部循环、尾跳转、间接控制和调用合同缺失。原 ABI 与覆盖拒绝断言仍保留。

## 3. 优先分析已有真实库，不重跑排除案例

所选函数名是本次分析参数；分析实现不包含该名称的特殊规则。更换种子时使用相应编译器函数符号。

```bash
python3 "$PHASE217_MACHINE_CLI" --manifest "$PHASE216_PARENT/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "$PHASE217_PARENT/machine-analysis.json" --profile-output "$PHASE217_PARENT/machine-analysis-profile.json" > "$PHASE217_PARENT/machine-analysis.log" 2>&1
PHASE217_STATUS=$?
printf 'machine_analysis_status=%s\n' "$PHASE217_STATUS"
```

0 表示分析和独立重派生成功，**不要求** `normalControlFlowClosed` 或 `stackPointerRelationChecked` 为真，不代表 ABI/程序评估通过。存在未知调用或尾跳转时必须报告缺口。2 表示输入、身份、符号、解码或核验失败。输出文件不可覆盖。

此步骤直接读取清单引用的现存工程文件；若原文件已移动/改变则拒绝，不能编辑清单摘要使其通过。不会接受旧 Phase215 收据为 Phase217 的当前语义验证证据。

## 4. 独立重派生与缓存一致性

```bash
python3 "$PHASE217_MACHINE_CLI" --check "$PHASE217_PARENT/machine-analysis.json" --profile-output "$PHASE217_PARENT/machine-check-cached-profile.json" > "$PHASE217_PARENT/machine-check-cached.log" 2>&1
PHASE217_STATUS=$?
printf 'machine_check_cached_status=%s\n' "$PHASE217_STATUS"
```

```bash
python3 "$PHASE217_MACHINE_CLI" --check "$PHASE217_PARENT/machine-analysis.json" --verification-cache-mib 0 --profile-output "$PHASE217_PARENT/machine-check-no-cache-profile.json" > "$PHASE217_PARENT/machine-check-no-cache.log" 2>&1
PHASE217_STATUS=$?
printf 'machine_check_no_cache_status=%s\n' "$PHASE217_STATUS"
cmp "$PHASE217_PARENT/machine-check-cached.log" "$PHASE217_PARENT/machine-check-no-cache.log"
PHASE217_STATUS=$?
printf 'machine_check_comparison_status=%s\n' "$PHASE217_STATUS"
```

三项应为 0。可修改副本的图或 SP 结果并重新计算摘要作为反例；原检查器应拒绝该副本，不能修改原记录。

优先提供 `regression.log`、`machine-analysis.log`、`machine-analysis.json` 及两份 machine-check 日志。新结果包含实际调用点、跳转缺口及 SP 失败前提，可据此确定后续调用、返回、保存寄存器和内部访问证明的具体生产者。

## 尚未完成的工作

本轮不授予全程序 L1/L2/L3、不改变源排除、不推断种子意图。正常控制流和 SP 检查只是后续完整机器 ABI 的必要前提。最终程序证明还需要完整调用/退出、对象访问、依赖、输入/输出、运行映像、独立语义审计及适用的 L3 后端，不能由本轮局部结果替代。

不要为使当前排除实例显示覆盖而修改源条件、移除义务、绕过 L1，或切换另一条翻译路径。本指南的第 3–4 步用于分析这些必要前提，不能与完整工程验收混同。
