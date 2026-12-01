# Phase224：控制存储与数据写入效果的组合修订

基线：Phase223 12f5ba4fd46990807ff2c480e35ebb3ea106bc0b。继续使用原翻译入口、原 SLEIGH/CFG/帧引擎、原工程检查器；没有按GMP函数名称、表地址或字节串选择策略。

## 本轮实质修订

1. 正常整数寄存器/返回帧性质不再隐含“调用方数据全部不变”。允许正常帧性质与数据写入共存。每个合同都携带精确图像、函数、机器区域和代码身份绑定的 may-write 摘要。
2. 在入口SP坐标中合并已证明的写入区间；沿原调用和尾转移边组合坐标。动态绑定仍须原证明，名字相同不授予绑定。未知地址、未闭合控制流、范围或预算耗尽变成 unknownWrite，不能丢弃不利写入。
3. 原调用消费者先应用被调用方的写入效果，再保留调用方内存事实。范围已知时使重叠单元失效；写入未知、摘要缺失或不合法时使全部内存事实失效。单独证明寄存器帧不能保留旧数据。
4. 条件帧前提只保护返回地址、SP和保存寄存器恢复所需的潜在存储。普通数据常量不在条件下自动保留。删除 callerLiveStorageMustBePreserved；允许输出和scratch改变，但对象权限与边界并未因此获证。
5. 正常帧与条件帧合同升为v2；仍由原独立检查重新派生。旧合同不能靠修改JSON或重新计算摘要升级。
6. 映射诊断不再把主可写加载段重复计作独立文件别名。真正的独立可写文件别名继续阻止只读读取；静态RELRO标记仍不授权读取可写表。

MAX_WRITE_RANGES 是精度/资源预算，不是忽略写入的许可。区间按字节保守合并，任何不受支持的情形保留未知效果。正常帧证明可能在未知数据效果时成立；该效果会在调用方清除内存事实，不能据此证明完整ABI或对象合法性。

## 没有完成的义务

本轮不是完整L0-L3验收实现。循环对象边界、实际动态绑定、装载后RELRO/自然映像事件、编译上下文精化、程序级输入/输出/终止关系、独立审计、可达实例规范覆盖和种子已有L3属性证明仍未全部闭合。本轮没有生产这些运行事实，不能把新的局部帧证明填入这些义务。

已有种子仍受源条件排除时，保留原L2拒绝；不能删除源条件制造执行覆盖。已有意图缺失时仍明确报告。当前保留映像分析与历史Phase215正式评估不能混为一次新的正式评估。

测试更正了一项旧RV断言：指针STORE后寄存器返回可以成立，但不意味着调用方内存不变。新增有保存RA的真实RV调用反例，证明未知写入仍阻断调用方返回证明。未删除损坏返回地址、保存寄存器、栈状态、非法映射或伪造证据的反例。

本地执行环境不可用，本轮由远端CI验证。CI夹具不替代原GMP库复验。

## 1. 新工作树

先恢复原PHASE223_PARENT和PHASE216_PARENT；不要使用空变量拼接路径。分块执行，失败时停在该步。

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
test -d "${PHASE223_PARENT:?请先恢复原Phase223目录}"
test -s "${PHASE216_PARENT:?请先恢复原Phase216目录}/proof-analysis-inputs/manifest.json"
```

```bash
git -C "${REPO:?}" fetch origin phase224-control-memory-effects
```

```bash
PHASE224_TOOLING=$(mktemp -d "${REPO:?}/experiment/results/tooling-phase224-XXXXXX") && export PHASE224_TOOLING
```

```bash
git -C "${REPO:?}" worktree add --detach "${PHASE224_TOOLING:?}" origin/phase224-control-memory-effects
```

```bash
export PYTHONPATH="${PHASE224_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
git -C "$PHASE224_TOOLING" rev-parse HEAD
git -C "$PHASE224_TOOLING" status --short
```

## 2. 原回归与新增反例

```bash
python3 - <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path
root = Path(os.environ['PHASE224_TOOLING']).resolve(strict=True)
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', (root / '.github/workflows/phase224-control-memory.yml').read_text(), re.M)
if len(paths) != 52 or len(set(paths)) != 52 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
```

保留通过、跳过及失败的实际数量。全仓库旧legacy检查与本轮选定回归分开报告。

## 3. 原GMP库复验与独立检查

输出目录必须不存在；已存在时更换后缀。此工具不会执行库程序，不重新翻译语料，只运行原保留字节分析及两个独立检查过程。

```bash
export PHASE224_PARENT="${PHASE223_PARENT:?}/phase224-control-memory-01"
```

```bash
python3 "${PHASE224_TOOLING:?}/experiment/verify_program_machine.py" --manifest "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "${PHASE224_PARENT:?}"
PHASE224_STATUS=$?
printf 'verification_status=%s\n' "$PHASE224_STATUS"
```

```bash
python3 -m json.tool "${PHASE224_PARENT:?}/diagnostics.json"
```

## 4. 结果核查

优先提供提交号、verification_status、diagnostics.json，及三个阶段profile中的wallSeconds和前十项exclusiveSeconds。原库和源码不用重传。

- normalFrameMemoryEffects：新增列出已证明正常帧函数的写入摘要，不能只看普通帧通过数量。
- frameMemoryEffects.unknownWrite：为true时不允许调用方保留旧内存值。
- entrySpWriteRanges：是入口SP相对的保守写入范围，不是对象访问权限证明。
- callerDataPreservationImpliedByFrame：应为false。
- 条件前提的protectedStorageKind应为return-and-frame-restoration-values；输出/scratch允许改变。
- 真正覆盖保存槽或返回字的反例仍应未决；不得把未知效果当作无效果。
- rootNormalFrameTransferVerified、programProofProduced、semanticApproval必须按实际证据解释；局部帧增加不意味着正式L1-L3通过。

若还需完整正式复验，须使用本工作树和原api-replay/api-assess入口生成新目录、新收据。不要使用历史Phase215结果声称Phase224正式评估已通过，也不要为获得通过而修改原合同、比较策略或所需层级。
