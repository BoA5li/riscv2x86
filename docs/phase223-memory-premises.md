# Phase223：精确映像诊断与条件帧证明

基线为 Phase222 `2c6484d8fe3bfb1a41c13579801f24b6d5ca90b7`。

本轮使用原 `program_machine_image`、有限值分析、SLEIGH、CFG、帧值流和独立重派生检查。没有更换翻译路径，没有按函数名、源码文本、表地址或固定字节数量选择策略。

## 已实施的修改

- 跳转表拒绝现在附带 `mappingAssessment`：精确图像摘要、所有相交的分配节和加载段、范围与权限、文件偏移、可写别名、重定位写入范围，以及 GNU_RELRO 覆盖。旧的严格读取条件保留。GNU_RELRO 声明不是加载器保护事件，不会使原先被拒绝的可写表直接通过。
- 原帧值流现在跟踪入口寄存器加减常量的模64位表达式；可证明完整寄存器经过逆运算恢复，不能把32位覆盖等同64位恢复。表达式的指针角色、对象边界仍未证明。
- 对非栈写入阻断的函数，用同一个 `_lemma` 引擎重新派生 `conditionalFrameContract`：只有假定列出的具体写入不破坏已跟踪帧字节和调用方活跃存储，才能得到条件帧结论。每个前提绑定图像、函数主体、代码、机器区域、指令、P-code操作及全执行量化范围。
- 条件派生不会把假定当前提已证明；`premisesVerified`、`ordinaryCallConsumptionGranted`、对象访问和完整ABI验收均为 false。其私有执行上下文被丢弃，普通调用合同仍使用原无条件派生。未绑定动态槽和其他调用效果不能借此通过。
- 新增 `diagnostics.json`。它从已经独立检查的分析产物提取条件证明、具体非帧写入和映射拒绝；无需再次上传庞大的全部控制流证据。原 `summary.json` 保留。

## 当前未完成的任务

本轮不生成完整程序证明。以下仍需要真实的证据生产者和消费连接：可变表写入不变性或运行映像保护、指针对象生命周期/边界/别名、实际PLT/GOT绑定和被调用效果、编译上下文语义精化、输入与输出/终止关系、规范实例实际覆盖、独立程序审计，以及种子已有意图对应的L3验证。缺失意图应明确报告。

条件证明是 `P => frame`，不是 `P`，也不是无条件的 `frame`。应先查看条件证明是否成立及剩余原因，再为其前提生产证据。禁止把条件字段复制为普通合同字段或手工把前提设为true。独立检查重派生将拒绝此类修改，即使重新计算JSON摘要。

原始GMP库未包含在本轮回归环境中。当前环境中旧实验的 local-source.so/local-target.so 是合成夹具，不能冒充用户原始库。必须执行下面的原库复验。

## 1. 获取代码

在原能运行Phase222回归的Python环境中，逐块执行。先恢复已有PHASE216_PARENT，不能把空变量拼成根目录。

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
test -s "${PHASE216_PARENT:?请先恢复原实验目录}/proof-analysis-inputs/manifest.json"
```

```bash
git -C "${REPO:?}" fetch origin phase223-mapped-memory-contracts
```

```bash
PHASE223_TOOLING=$(mktemp -d "${REPO:?}/experiment/results/tooling-phase223-XXXXXX") && export PHASE223_TOOLING
```

```bash
git -C "${REPO:?}" worktree add --detach "${PHASE223_TOOLING:?}" origin/phase223-mapped-memory-contracts
```

```bash
export PYTHONPATH="${PHASE223_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
git -C "$PHASE223_TOOLING" rev-parse HEAD
```

## 2. 执行51个测试文件

保留真实通过、跳过和失败数量，不删除不利反例。

```bash
python3 - <<'PY'
import os
import re
import subprocess
import sys
from pathlib import Path
root = Path(os.environ['PHASE223_TOOLING']).resolve(strict=True)
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', (root / '.github/workflows/phase223-memory-premises.yml').read_text(), re.M)
if len(paths) != 51 or len(set(paths)) != 51 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
```

## 3. 原库分析与两次独立检查

使用新输出目录；若已存在，把01改为02。工具拒绝覆盖。此步骤不执行库二进制。

```bash
export PHASE223_PARENT="${PHASE216_PARENT:?}/phase223-memory-premises-01"
```

```bash
python3 "${PHASE223_TOOLING:?}/experiment/verify_program_machine.py" --manifest "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "${PHASE223_PARENT:?}" > "${PHASE223_PARENT:?}.log" 2>&1
PHASE223_STATUS=$?
printf 'verification_status=%s\n' "$PHASE223_STATUS"
```

## 4. 提供精简结果

```bash
python3 -m json.tool "${PHASE223_PARENT:?}/diagnostics.json"
```

请优先提供 diagnostics.json、代码commit、verification_status。状态非0时先提供 ${PHASE223_PARENT}.log 与对应失败阶段日志，不把失败检查的空结果当作分析成功。

重点看：

- `mappingAssessment.reasonCodes` 是否明确指出可写节、可写段、文件偏移、别名或重定位；`relroRanges` 仅是记录事实。
- `conditionalNormalFrameFunctionCount` 与 `ordinaryNormalFrameFunctionCount` 分开。前者增加不代表调用已通过。
- `premises` 是否给出可用于下一步对象关系分析的有效地址表达式、位宽、受保护区间和精确操作；未知表达式仍需进一步值流分析。
- `remainingReasonCodes` 若还有返回状态、间接控制或调用缺口，单补写入隔离不足以解决该函数。
- `unboundDynamicCallCount`、`rootNormalFrameTransferVerified` 和全局 false 验收字段是否保持真实。

性能对比请提供三个 *-profile.json 的 wallSeconds 与前十项 exclusiveSeconds。条件值流是额外工作，不能在性能对比中把新增证明步骤的耗时隐去，也不能用缓存跳过独立检查。
